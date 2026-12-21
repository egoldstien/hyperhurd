//! The `Authenticator` boundary: what the engine hands over and what a verdict looks like.

#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod tls12_support;

use tlskit::Alert;
use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};

type Seen = (Vec<Vec<u8>>, u16, Vec<u8>, Vec<u8>, Option<String>);

struct Recorder {
    seen: Vec<Seen>,
    answer: Verdict,
}

impl Authenticator for Recorder {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.seen.push((
            a.certificates.iter().map(|c| c.to_vec()).collect(),
            a.scheme.0,
            a.signed_content.to_vec(),
            a.signature.to_vec(),
            a.server_name.map(str::to_owned),
        ));
        self.answer
    }
}

#[test]
fn authenticator_receives_chain_and_signed_data() {
    let mut rec = Recorder {
        seen: Vec::new(),
        answer: Verdict::Accept,
    };
    let (leaf, ca) = ([0x30u8, 0x01, 0xaa], [0x30u8, 0x01, 0xbb]);
    let auth = ServerAuth {
        version: ProtocolVersion::Tls13,
        server_name: Some("example.test"),
        certificates: vec![&leaf[..], &ca[..]],
        scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        signed_content: b"content",
        signature: b"sig",
    };
    let dynamic: &mut dyn Authenticator = &mut rec;
    assert_eq!(dynamic.authenticate_server(&auth), Verdict::Accept);
    assert_eq!(rec.seen.len(), 1);
    let (chain, scheme, content, sig, name) = &rec.seen[0];
    assert_eq!(chain, &[leaf.to_vec(), ca.to_vec()]);
    assert_eq!(*scheme, 0x0403);
    assert_eq!(content, b"content");
    assert_eq!(sig, b"sig");
    assert_eq!(name.as_deref(), Some("example.test"));
}

/// A server signer whose signature is never looked at: the client's Authenticator rejects before it matters.
struct JunkSigner13;

impl tlskit::tls13::Signer for JunkSigner13 {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _content: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 0x00])
    }
}

/// Both engines' clients (TLS 1.3 and TLS 1.2), against the crate's own servers: a rejecting Authenticator ends the
/// handshake with the alert it names, the alert reaches the server on the wire (the server reports exactly that
/// alert), the client accepts no application data afterwards and neither side completes. The per-engine rows
/// (`tls12_rejection_aborts_with_the_right_alert` here and the TLS 1.3 test in `tests/tls13.rs`) stay as they are.
#[test]
fn rejection_aborts_with_the_right_alert() {
    use tls12_support::{TestAuth, TestSigner, chain, random as random12, rsa_private};
    use tlskit::Error;
    use tlskit::tls12::{Client as Client12, Config as Config12, Event as Event12};
    use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
    use tlskit::tls13::{
        Client as Client13, ClientInputs, Config as Config13, Event as Event13, Server as Server13,
        ServerConfig as ServerConfig13, ServerInputs,
    };

    let alerts = [
        Alert::BadCertificate,
        Alert::UnknownCa,
        Alert::CertificateExpired,
        Alert::CertificateRevoked,
        Alert::CertificateUnknown,
        Alert::UnsupportedCertificate,
        Alert::AccessDenied,
        Alert::DecryptError,
        Alert::InternalError,
    ];
    for alert in alerts {
        // ---- TLS 1.3: the rejection comes with the server's CertificateVerify; the alert is protected under the
        // handshake keys, so the server decrypting it and reporting the same alert shows it was on the wire.
        let mut c = Client13::new(
            Config13 {
                server_name: Some("example.test".into()),
                ..Config13::default()
            },
            ClientInputs {
                random: [0x31; 32],
                legacy_session_id: Vec::new(),
                x25519_secret: Some([0x32; 32]),
                p256_secret: Some([0x33; 32]),
                p384_secret: Some([0x34; 48]),
            },
            TestAuth {
                reject: Some(alert),
                ..TestAuth::default()
            },
        )
        .unwrap();
        let mut s = Server13::new(
            ServerConfig13 {
                certificate_chain: vec![vec![0x30, 0x03, 0x02, 0x01, 0x05]],
                ..ServerConfig13::default()
            },
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            JunkSigner13,
        )
        .unwrap();
        let mut client_err = None;
        let mut server_err = None;
        for _ in 0..10 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            if !co.is_empty() {
                if let Err(e) = s.handle_input(&co) {
                    server_err.get_or_insert(e);
                }
            }
            if !so.is_empty() {
                if let Err(e) = c.handle_input(&so) {
                    client_err.get_or_insert(e);
                }
            }
        }
        assert_eq!(
            client_err,
            Some(Error::Alert(alert)),
            "TLS 1.3 client, {alert:?}"
        );
        assert_eq!(
            server_err,
            Some(Error::Alert(alert)),
            "the alert on the wire, {alert:?}"
        );
        let mut got = Vec::new();
        while let Some(e) = s.poll_event() {
            got.push(e);
        }
        assert!(got.contains(&Event13::AlertReceived(alert)));
        assert!(
            !got.iter()
                .any(|e| matches!(e, Event13::HandshakeComplete | Event13::ApplicationData(_)))
        );
        assert_eq!(c.handshake().authenticator().calls.len(), 1);
        assert!(!c.is_connected() && !s.is_connected());
        assert!(c.send_application_data(b"data").is_err());
        assert!(s.send_application_data(b"data").is_err());
        assert!(
            c.handle_input(b"\x17\x03\x03\x00\x05hello").is_err(),
            "nothing is accepted afterwards"
        );
        while let Some(e) = c.poll_event() {
            assert!(!matches!(
                e,
                Event13::HandshakeComplete | Event13::ApplicationData(_)
            ));
        }

        // ---- TLS 1.2: the rejection happens at the ServerKeyExchange; the alert is a plaintext record.
        let mut c = Client12::new(
            Config12 {
                server_name: Some("example.test".into()),
                ..Config12::default()
            },
            random12(3),
            TestAuth {
                reject: Some(alert),
                ..TestAuth::default()
            },
        )
        .unwrap();
        let mut s = Server12::new(
            ServerConfig12::new(vec![
                Credential::ecdhe(chain(), Box::new(TestSigner::ecdsa_p256()))
                    .with_rsa_decryption_key(rsa_private()),
            ]),
            random12(9),
        )
        .unwrap();
        let mut client_err = None;
        let mut server_err = None;
        for _ in 0..10 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            if !co.is_empty() {
                if let Err(e) = s.handle_input(&co) {
                    server_err.get_or_insert(e);
                }
            }
            if !so.is_empty() {
                if let Err(e) = c.handle_input(&so) {
                    client_err.get_or_insert(e);
                }
            }
        }
        assert_eq!(
            client_err,
            Some(Error::Alert(alert)),
            "TLS 1.2 client, {alert:?}"
        );
        assert_eq!(
            server_err,
            Some(Error::Alert(alert)),
            "the alert on the wire, {alert:?}"
        );
        let mut got = Vec::new();
        while let Some(e) = s.poll_event() {
            got.push(e);
        }
        assert!(
            !got.iter()
                .any(|e| matches!(e, Event12::HandshakeComplete | Event12::ApplicationData(_)))
        );
        assert_eq!(c.authenticator().calls.len(), 1);
        assert!(!c.is_established() && !s.is_established());
        assert!(c.send_application_data(b"data").is_err());
        assert!(s.send_application_data(b"data").is_err());
        assert!(c.handle_input(b"\x17\x03\x03\x00\x05hello").is_err());
    }
}

// The TLS 1.2 path alone, over the scripted server: a rejecting Authenticator ends the handshake with the alert it
// names. The combined row above (`rejection_aborts_with_the_right_alert`) drives both real engines.
#[test]
fn tls12_rejection_aborts_with_the_right_alert() {
    use tls12_support::{P256, SERVER_HELLO_DONE, Server, TestAuth, X25519, deliver, hs, random};
    use tlskit::Error;
    use tlskit::tls12::{Config, Handshake};

    let alerts = [
        Alert::BadCertificate,
        Alert::UnknownCa,
        Alert::CertificateExpired,
        Alert::CertificateRevoked,
        Alert::CertificateUnknown,
        Alert::UnsupportedCertificate,
        Alert::AccessDenied,
        Alert::DecryptError,
        Alert::InternalError,
    ];
    for (suite, group) in [(0xc02b_u16, X25519), (0xc02f, P256), (0xcca9, P256)] {
        for alert in alerts {
            let mut server = Server::new(suite, group);
            let mut auth = TestAuth {
                reject: Some(alert),
                ..TestAuth::default()
            };
            let cfg = Config {
                server_name: Some("example.test".into()),
                ..Config::default()
            };
            let (mut engine, ch) = Handshake::new(cfg, random(1)).unwrap();
            let flight = server.hello_flight(&ch);
            // The rejection happens when the ServerKeyExchange is judged: nothing of the client's flight exists.
            let mut got = Vec::new();
            let err = {
                let mut err = None;
                for m in &flight {
                    match engine.handle_handshake(m, &mut auth) {
                        Ok(out) => got.extend(out),
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
                err.expect("the handshake must end")
            };
            assert_eq!(err, Error::Alert(alert));
            assert!(
                got.is_empty(),
                "no handshake message, key or completion after a rejection"
            );
            assert_eq!(auth.calls.len(), 1);
            // The alert to send is the one the Authenticator named, once; no application data is accepted, and
            // neither the rest of the flight nor a later ServerHelloDone revives the connection.
            assert_eq!(engine.take_alert(), Some(alert));
            assert_eq!(engine.take_alert(), None);
            assert!(!engine.accepts_application_data());
            assert!(engine.is_closed());
            assert!(deliver(&mut engine, &flight, &mut auth).is_err());
            assert!(
                engine
                    .handle_handshake(&hs(SERVER_HELLO_DONE, &[]), &mut auth)
                    .is_err()
            );
            assert!(engine.handle_change_cipher_spec(&[1]).is_err());
            assert!(!engine.accepts_application_data());
        }
    }
}
