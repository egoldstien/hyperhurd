//! Tests of the `tls::Client` front end (one client for TLS 1.3 and TLS 1.2) against the scripted servers of
//! `tests/common/tls13_peer.rs` and `tests/tls12_support`, over real records. The M9 rows it fills are tested in
//! `tests/rdp_needs.rs` with the same support code (`tests/facade_support`).
#![allow(clippy::pedantic, clippy::type_complexity, clippy::too_many_lines)]

mod common;
mod facade_support;
mod tls12_support;

use facade_support::*;
use tlskit::tls::{Config, ConfigBuilder, ConfigError, Event, ExtendedMainSecret, ProtocolVersion};
use tlskit::{Alert, Error};

fn ext_of(h: &common::tls13_peer::ParsedClientHello, t: u16) -> Option<Vec<u8>> {
    h.ext(t).map(<[u8]>::to_vec)
}

/// The alert records (`level`, `description`) in plaintext output.
fn alerts(out: &[u8]) -> Vec<(u8, u8)> {
    plain_records(out)
        .into_iter()
        .filter(|(t, _)| *t == 21)
        .map(|(_, d)| (d[0], d[1]))
        .collect()
}

// ---- one ClientHello for both versions ----------------------------------------------------------------------------

#[test]
fn combined_hello_offers_both_versions() {
    let mut c = client(named("example.test").build().unwrap(), 1);
    let out = c.take_output();
    assert_eq!(out[..3], [0x16, 0x03, 0x01]);
    let h = hello_of(&out);
    assert_eq!(h.legacy_version, 0x0303);
    // TLS 1.3 suites first, then the TLS 1.2 AEAD ones.
    assert_eq!(
        h.suites,
        [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030
        ]
    );
    assert_eq!(ext_of(&h, 43), Some(vec![4, 3, 4, 3, 3]));
    assert_eq!(ext_of(&h, 0x0017), Some(vec![]));
    assert_eq!(ext_of(&h, 0xff01), Some(vec![0]));
    assert_eq!(ext_of(&h, 11), Some(vec![1, 0]));
    assert_eq!(h.shares().len(), 1);
    assert_eq!(h.shares()[0].0, 0x001d);
    assert_eq!(h.groups(), [0x001d, 0x0017, 0x0018]);
    assert!(h.session_id.is_empty());
    assert!(c.version().is_none());
    assert!(c.send_application_data(b"x").is_err());
}

/// RFC 9846 4.3.3 (B6): a facade configuration with its own list for certificates puts `signature_algorithms_cert` in
/// the combined hello right after `signature_algorithms`; an equal list or none sends nothing.
#[test]
fn the_facade_sends_signature_algorithms_cert_only_when_the_lists_differ() {
    use tlskit::auth::SignatureScheme;
    let hello = |cert: Option<Vec<SignatureScheme>>| {
        let mut b = named("example.test");
        b.certificate_signature_schemes = cert;
        let mut c = client(b.build().unwrap(), 1);
        let out = c.take_output();
        let h = hello_of(&out);
        let order: Vec<u16> = h.extensions.iter().map(|(t, _)| *t).collect();
        (ext_of(&h, 13), ext_of(&h, 50), order)
    };
    let (handshake_list, none, _) = hello(None);
    assert_eq!(none, None);
    let (_, same, _) = hello(Some(ConfigBuilder::default().signature_schemes.clone()));
    assert_eq!(same, None, "an equal list sends nothing");
    let (hs, cert, order) = hello(Some(vec![SignatureScheme(0x0403), SignatureScheme(0x0201)]));
    assert_eq!(hs, handshake_list, "the handshake list is untouched");
    assert_eq!(cert, Some(vec![0, 4, 4, 3, 2, 1]));
    let at = order.iter().position(|t| *t == 13).unwrap();
    assert_eq!(order[at + 1], 50, "right after signature_algorithms");
}

/// RFC 9846 4.5.1.1 (B8): the facade asks for stapling only when configured, and a stapled OCSP response reaches the
/// caller as an event before the handshake completes, whichever engine carried it.
#[test]
fn the_facade_asks_for_certificate_status_and_reports_the_response() {
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls13::{Server, ServerConfig, ServerCredential, ServerInputs};
    let ask = |on: bool| {
        let mut b = named("example.test");
        b.request_certificate_status = on;
        let c = client(b.build().unwrap(), 1);
        (c, on)
    };
    let (mut c, _) = ask(false);
    assert_eq!(ext_of(&hello_of(&c.take_output()), 5), None);
    let (mut c, _) = ask(true);
    let first = c.take_output();
    assert_eq!(ext_of(&hello_of(&first), 5), Some(vec![1, 0, 0, 0, 0]));
    // Against the crate's TLS 1.3 server with a response to staple.
    let ocsp = vec![0x30, 0x03, 0x0a, 0x01, 0x00];
    let cfg = ServerConfig {
        cipher_suites: vec![tlskit::tls13::CipherSuite::AES_128_GCM_SHA256],
        ..ServerConfig::default()
    };
    let inputs = ServerInputs::from_random(&mut *rng(5), &cfg.groups).unwrap();
    let cred = ServerCredential::new(
        common::tls13_peer::fake_chain(),
        EcdsaSigner::p256(common::tls13_peer::signing_key()),
    )
    .with_ocsp_response(ocsp.clone());
    let mut s = Server::new_with_credentials(
        cfg,
        inputs,
        tlskit::tls13::ExtraSecrets::default(),
        vec![cred],
    )
    .unwrap();
    s.handle_input(&first).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert!(c.is_established());
    let events: Vec<Event> = std::iter::from_fn(|| c.poll_event()).collect();
    assert_eq!(
        events,
        [
            Event::CertificateStatus {
                entry: 0,
                response: ocsp
            },
            Event::HandshakeComplete
        ]
    );
}

/// RFC 7250 (B5): the facade offers certificate types only when configured, and only in the TLS 1.3 hello.
#[test]
fn the_facade_offers_certificate_types_only_when_configured() {
    use tlskit::auth::CertificateType;
    let hello = |server: &[CertificateType], client_types: &[CertificateType]| {
        let mut b = named("example.test");
        b.server_certificate_types = server.to_vec();
        b.client_certificate_types = client_types.to_vec();
        let mut c = client(b.build().unwrap(), 1);
        let h = hello_of(&c.take_output());
        (ext_of(&h, 20), ext_of(&h, 19))
    };
    let (rpk, x509) = (CertificateType::RAW_PUBLIC_KEY, CertificateType::X509);
    assert_eq!(hello(&[], &[]), (None, None));
    assert_eq!(hello(&[x509], &[x509]), (None, None));
    assert_eq!(hello(&[rpk, x509], &[]), (Some(vec![2, 2, 0]), None));
    assert_eq!(hello(&[], &[rpk]), (None, Some(vec![1, 2])));
}

#[test]
fn tls13_server_gets_tls13() {
    for chunk in [usize::MAX, 1] {
        let mut c = client(named("example.test").build().unwrap(), 2);
        let mut p = complete13(&mut c, 0x1302, 0x001d, chunk);
        assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
        assert_eq!(c.cipher_suite(), Some(0x1302));
        assert_eq!(c.extended_main_secret(), Some(true));
        assert!(c.is_established());
        exchange13(&mut c, &mut p);
        assert_eq!(c.authenticator().unwrap().calls, 1);
        assert_eq!(
            c.authenticator().unwrap().names[0].as_deref(),
            Some("example.test")
        );
    }
}

#[test]
fn tls12_server_gets_tls12() {
    for chunk in [usize::MAX, 1] {
        let mut c = client(named("example.test").build().unwrap(), 3);
        let mut p = complete12(&mut c, server12(), chunk);
        assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
        assert_eq!(c.cipher_suite(), Some(0xc02b));
        assert_eq!(c.extended_main_secret(), Some(true));
        exchange12(&mut c, &mut p);
        assert_eq!(c.authenticator().unwrap().calls, 1);
        // The hand-over kept the transcript: the server verified the client's Finished over the sent ClientHello.
    }
}

#[test]
fn hello_retry_request_is_preserved() {
    let mut c = client(named("example.test").build().unwrap(), 4);
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x0017);
    let hrr =
        p.s.hello_retry_request(&p.ch.clone(), Some(0x0017), Some(&[9, 9]));
    let mut wire = Vec::new();
    p.tx.write(tlskit::record::ContentType::Handshake, &hrr, &mut wire)
        .unwrap();
    feed(&mut c, &wire, 1).unwrap();
    assert!(c.version() == Some(ProtocolVersion::Tls13));
    let out = c.take_output();
    let ch2_msg = hello_message(&out);
    let ch2 = p.s.take_client_hello(&ch2_msg);
    // The second ClientHello is the first with the share, and a cookie: suites and TLS 1.2 extensions repeat.
    assert_eq!(ch2.suites, p.ch.suites);
    assert_eq!(ch2.ext(43), p.ch.ext(43));
    assert_eq!(ch2.ext(0x0017), Some(&[][..]));
    assert_eq!(ch2.ext(0xff01), Some(&[0u8][..]));
    assert_eq!(ch2.shares().len(), 1);
    assert_eq!(ch2.shares()[0].0, 0x0017);
    assert_eq!(ch2.ext(44), Some(&[0u8, 2, 9, 9][..]));
    p.ch = ch2;
    let flight = p.flight(&[]);
    feed(&mut c, &flight, 7).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    p.take_client_finished(&c.take_output());
    exchange13(&mut c, &mut p);
}

#[test]
fn a_second_hello_retry_request_is_refused_by_the_engine() {
    let mut c = client(named("example.test").build().unwrap(), 4);
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x0017);
    let hrr = p.s.hello_retry_request(&p.ch.clone(), Some(0x0017), None);
    let mut wire = Vec::new();
    p.tx.write(tlskit::record::ContentType::Handshake, &hrr, &mut wire)
        .unwrap();
    feed(&mut c, &wire, usize::MAX).unwrap();
    c.take_output();
    // Replay the same HRR: the 1.3 engine owns the connection now and refuses it.
    assert!(feed(&mut c, &wire, usize::MAX).is_err());
}

#[test]
fn downgrade_sentinel_is_refused_in_both_forms() {
    for sentinel in [
        tlskit::tls12::DOWNGRADE_TLS12,
        tlskit::tls12::DOWNGRADE_TLS11,
    ] {
        let mut s = server12();
        s.random[24..].copy_from_slice(&sentinel);
        let mut c = client(named("example.test").build().unwrap(), 5);
        let mut p = Peer12::new(s);
        let flight = p.hello_flight(&c.take_output());
        let err = feed(&mut c, &flight, usize::MAX).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{err:?}");
        assert_eq!(
            alerts(&c.take_output()),
            [(2, Alert::IllegalParameter.to_u8())]
        );
        assert!(!c.is_established());
        assert!(c.handle_input(&[0]).is_err());
    }
}

#[test]
fn downgrade_sentinel_is_accepted_by_a_tls12_only_client() {
    // A client that never offered TLS 1.3 cannot be downgraded: a 1.3-capable server sets the sentinel for it.
    let mut s = server12();
    s.random[24..].copy_from_slice(&tlskit::tls12::DOWNGRADE_TLS12);
    let cfg = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: vec![0xc02b],
        ..named("example.test")
    }
    .build()
    .unwrap();
    let mut c = client(cfg, 5);
    complete12(&mut c, s, usize::MAX);
    assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
}

// ---- floor and ceiling ----------------------------------------------------------------------------------------------

#[test]
fn floor_tls13_refuses_a_tls12_server() {
    let cfg = ConfigBuilder {
        floor: ProtocolVersion::Tls13,
        cipher_suites: vec![0x1301, 0x1303],
        ..named("example.test")
    }
    .build()
    .unwrap();
    let mut c = client(cfg, 6);
    let out = c.take_output();
    let h = hello_of(&out);
    assert_eq!(h.suites, [0x1301, 0x1303]);
    assert_eq!(ext_of(&h, 43), Some(vec![2, 3, 4]), "TLS 1.3 only");
    assert_eq!(ext_of(&h, 0x0017), None);
    assert_eq!(ext_of(&h, 0xff01), None);
    let mut p = Peer12::new(server12());
    let flight = p.hello_flight(&out);
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
    assert_eq!(
        alerts(&c.take_output()),
        [(2, Alert::ProtocolVersion.to_u8())]
    );
}

#[test]
fn ceiling_tls12_sends_a_tls12_hello_and_refuses_tls13() {
    let cfg = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: vec![0xc02b, 0xc02f],
        ..named("example.test")
    }
    .build()
    .unwrap();
    let mut c = client(cfg.clone(), 7);
    let out = c.take_output();
    let h = hello_of(&out);
    assert_eq!(h.suites, [0xc02b, 0xc02f]);
    assert_eq!(ext_of(&h, 43), None, "no supported_versions");
    assert_eq!(ext_of(&h, 51), None, "no key_share");
    assert_eq!(ext_of(&h, 0x0017), Some(vec![]));
    assert!(h.ext(0).is_some() && h.ext(13).is_some() && h.ext(10).is_some());
    // The same configuration completes against a TLS 1.2 server ...
    let mut c2 = client(cfg.clone(), 7);
    complete12(&mut c2, server12(), usize::MAX);
    assert_eq!(c2.version(), Some(ProtocolVersion::Tls12));
    // ... and a ServerHello that selects TLS 1.3 (supported_versions) is refused, not followed.
    let mut c3 = client(cfg, 7);
    let out3 = c3.take_output();
    let mut s = server12();
    let mut msgs = s.hello_flight(&hello_message(&out3));
    let mut sh = s.default_sh();
    sh.exts.as_mut().unwrap().push((43, vec![3, 4]));
    msgs[0] = tls12_support::encode_sh(&sh);
    let flight = Peer12::new(server12()).records(&msgs);
    assert!(feed(&mut c3, &flight, usize::MAX).is_err());
    assert_eq!(c3.version(), Some(ProtocolVersion::Tls12));
    assert!(!c3.is_established());
}

// ---- the validated Config -------------------------------------------------------------------------------------------

fn refused(b: ConfigBuilder) -> ConfigError {
    b.build().expect_err("must be refused")
}

#[test]
fn config_refuses_invalid_combinations_precisely() {
    use ProtocolVersion::{Tls12, Tls13};
    let d = Config::builder;
    assert!(d().build().is_ok());
    assert_eq!(
        refused(ConfigBuilder {
            floor: Tls13,
            ceiling: Tls12,
            ..d()
        }),
        ConfigError::FloorAboveCeiling
    );
    assert_eq!(
        refused(ConfigBuilder {
            cipher_suites: vec![],
            ..d()
        }),
        ConfigError::NoCipherSuite
    );
    assert_eq!(
        refused(ConfigBuilder {
            cipher_suites: vec![0x1301, 0x0035],
            ..d()
        }),
        ConfigError::UnknownCipherSuite(0x0035)
    );
    assert_eq!(
        refused(ConfigBuilder {
            cipher_suites: vec![0x1301, 0x1301, 0xc02b],
            ..d()
        }),
        ConfigError::DuplicateCipherSuite(0x1301)
    );
    // TLS 1.3 only suites with floor 1.2: the range reaches TLS 1.2 and has nothing for it.
    assert_eq!(
        refused(ConfigBuilder {
            cipher_suites: vec![0x1301, 0x1302],
            ..d()
        }),
        ConfigError::NoSuiteForVersion(Tls12)
    );
    // TLS 1.2 only suites with ceiling 1.3.
    assert_eq!(
        refused(ConfigBuilder {
            cipher_suites: vec![0xc02b],
            ..d()
        }),
        ConfigError::NoSuiteForVersion(Tls13)
    );
    // A suite the range cannot use.
    assert_eq!(
        refused(ConfigBuilder {
            ceiling: Tls12,
            cipher_suites: vec![0xc02b, 0x1301],
            ..d()
        }),
        ConfigError::Tls13SuiteBelowCeiling(0x1301)
    );
    assert_eq!(
        refused(ConfigBuilder {
            floor: Tls13,
            cipher_suites: vec![0x1301, 0xc02b],
            ..d()
        }),
        ConfigError::Tls12SuiteAboveFloor(0xc02b)
    );
    // RSA key transport needs the flag, and with it is accepted.
    let rsa = ConfigBuilder {
        cipher_suites: vec![0x1301, 0xc02b, 0x009c],
        ..d()
    };
    assert_eq!(
        refused(rsa.clone()),
        ConfigError::RsaKeyTransportWithoutFlag(0x009c)
    );
    assert!(
        ConfigBuilder {
            allow_rsa_key_transport: true,
            ..rsa
        }
        .build()
        .is_ok()
    );
    assert_eq!(
        refused(ConfigBuilder {
            groups: vec![],
            ..d()
        }),
        ConfigError::NoGroup
    );
    assert_eq!(
        refused(ConfigBuilder {
            groups: vec![0x001d, 0x001e],
            ..d()
        }),
        ConfigError::UnsupportedGroup(0x001e)
    );
    assert_eq!(
        refused(ConfigBuilder {
            groups: vec![0x001d, 0x001d],
            ..d()
        }),
        ConfigError::DuplicateGroup(0x001d)
    );
    assert_eq!(
        refused(ConfigBuilder {
            signature_schemes: vec![],
            ..d()
        }),
        ConfigError::NoSignatureScheme
    );
    for bad in ["", "exa mple", "example.test.", "\u{e9}.test"] {
        assert_eq!(
            refused(ConfigBuilder {
                server_name: Some(bad.into()),
                ..d()
            }),
            ConfigError::InvalidServerName,
            "{bad:?}"
        );
    }
    assert_eq!(
        refused(ConfigBuilder {
            server_name: Some("a".repeat(256)),
            ..d()
        }),
        ConfigError::InvalidServerName
    );
    assert_eq!(
        refused(ConfigBuilder {
            alpn: vec![vec![]],
            ..d()
        }),
        ConfigError::InvalidAlpnProtocol
    );
    assert_eq!(
        refused(ConfigBuilder {
            alpn: vec![vec![b'a'; 256]],
            ..d()
        }),
        ConfigError::InvalidAlpnProtocol
    );
    // Valid narrowing works and the accessors report it.
    let c = ConfigBuilder {
        floor: Tls13,
        cipher_suites: vec![0x1303],
        ..d()
    }
    .build()
    .unwrap();
    assert_eq!(
        (c.floor(), c.ceiling(), c.cipher_suites()),
        (Tls13, Tls13, &[0x1303][..])
    );
    // The error converts to the crate error with its text and displays the code point.
    let e: Error = ConfigError::NoGroup.into();
    assert_eq!(e, Error::Invalid("no group listed"));
    assert!(
        ConfigError::UnknownCipherSuite(0x35)
            .to_string()
            .contains("0x0035")
    );
}

#[test]
fn config_defaults_are_the_safe_ones() {
    let c = Config::builder().build().unwrap();
    assert_eq!(c.floor(), ProtocolVersion::Tls12);
    assert_eq!(c.ceiling(), ProtocolVersion::Tls13);
    assert_eq!(c.extended_main_secret(), ExtendedMainSecret::Required);
    assert!(!c.resumption());
    assert!(
        c.cipher_suites()
            .iter()
            .all(|s| ![0x009c, 0x009d].contains(s))
    );
    assert_eq!(c.sni_name(), None);
}

// ---- resumption flag --------------------------------------------------------------------------------------------------

#[test]
fn resumption_is_off_by_default_and_a_store_alone_enables_nothing() {
    let off = hello_of(&client(named("rdp.test").build().unwrap(), 9).take_output());
    // No session id, no session_ticket (35), no pre_shared_key (41). psk_key_exchange_modes (45) is always listed (psk_dhe_ke
    // only): Windows Server 2025 (Schannel) sends internal_error after the handshake to a hello without it.
    assert_eq!(off.ext(45), Some(&[1u8, 1][..]));
    assert!(off.session_id.is_empty());
    for t in [35u16, 41] {
        assert!(off.ext(t).is_none(), "extension {t}");
    }
    // The switch is refused without somewhere to keep sessions: no silent no-op.
    let flagged = ConfigBuilder {
        resumption: true,
        ..named("rdp.test")
    };
    assert_eq!(
        flagged.build().unwrap_err(),
        tlskit::tls::ConfigError::ResumptionWithoutStore
    );
    // A store with the switch off changes no octet (tests/facade_resume.rs has the resumption itself).
    let with_store = ConfigBuilder {
        session_store: Some(
            common::Locked::new(tlskit::resume::MemorySessionStore::new(
                4,
                tlskit::resume::Policy12::default(),
            ))
            .handle(),
        ),
        ..named("rdp.test")
    }
    .build()
    .unwrap();
    assert!(!with_store.resumption() && !with_store.resumption_active());
    let on_bytes = client(with_store, 9).take_output();
    let off_bytes = client(named("rdp.test").build().unwrap(), 9).take_output();
    assert_eq!(on_bytes, off_bytes);
    // A TLS 1.3 NewSessionTicket after the handshake is ignored without error.
    let mut c = client(named("rdp.test").build().unwrap(), 9);
    let mut p = complete13(&mut c, 0x1301, 0x001d, usize::MAX);
    let nst = {
        let mut body = vec![0, 0, 0x1c, 0x20, 1, 2, 3, 4, 0];
        body.extend_from_slice(&[0, 4, 9, 9, 9, 9]);
        body.extend_from_slice(&[0, 0]);
        common::tls13_peer::frame(4, &body)
    };
    let mut wire = Vec::new();
    p.tx.write(tlskit::record::ContentType::Handshake, &nst, &mut wire)
        .unwrap();
    c.handle_input(&wire).unwrap();
    assert!(c.is_established() && c.poll_event().is_none());
}

#[test]
fn middlebox_compatibility_sends_a_session_id_that_is_not_resumption() {
    let cfg = ConfigBuilder {
        middlebox_compatibility: true,
        ..named("rdp.test").clone()
    }
    .build()
    .unwrap();
    let mut c = client(cfg.clone(), 3);
    let out = c.take_output();
    let h = hello_of(&out);
    assert_eq!(h.session_id.len(), 32);
    // A TLS 1.2 server answers with its own id and the handshake completes on the TLS 1.2 engine.
    let mut c2 = client(cfg, 3);
    complete12(&mut c2, server12(), usize::MAX);
    assert_eq!(c2.version(), Some(ProtocolVersion::Tls12));
}

#[test]
fn close_and_errors_before_and_after_the_handshake() {
    let mut c = client(named("rdp.test").build().unwrap(), 8);
    let _ = c.take_output();
    assert!(c.authenticator().is_some());
    c.close().unwrap();
    assert_eq!(alerts(&c.take_output()), [(1, 0)]);
    // After the handshake, a close_notify is answered per version and application data refused afterwards.
    let mut c = client(named("rdp.test").build().unwrap(), 8);
    let mut p = complete12(&mut c, server12(), usize::MAX);
    c.close().unwrap();
    assert!(c.send_application_data(b"x").is_err());
    let _ =
        p.tx.write(tlskit::record::ContentType::Alert, &[1, 0], &mut Vec::new());
    let mut c = client(named("rdp.test").build().unwrap(), 8);
    let mut p = complete13(&mut c, 0x1301, 0x001d, usize::MAX);
    c.close().unwrap();
    assert!(c.send_application_data(b"x").is_err());
    let mut wire = Vec::new();
    p.tx.write(tlskit::record::ContentType::Alert, &[1, 0], &mut wire)
        .unwrap();
    c.handle_input(&wire).unwrap();
    assert_eq!(c.poll_event(), Some(Event::PeerClosed));
}

#[test]
fn garbage_before_the_server_hello_is_the_tls13_engines_error() {
    let mut c = client(named("rdp.test").build().unwrap(), 8);
    let _ = c.take_output();
    // An application_data record where the ServerHello belongs.
    let e = c.handle_input(&[23, 3, 3, 0, 1, 0]).unwrap_err();
    assert!(matches!(e, Error::Alert(_)), "{e:?}");
    assert!(c.handle_input(&[0]).is_err());
    // A fatal alert record from a server that dislikes the offer.
    let mut c = client(named("rdp.test").build().unwrap(), 8);
    let _ = c.take_output();
    let e = c.handle_input(&[21, 3, 3, 0, 2, 2, 70]).unwrap_err();
    assert_eq!(e, Error::Alert(Alert::ProtocolVersion));
    assert_eq!(
        c.poll_event(),
        Some(Event::AlertReceived(Alert::ProtocolVersion))
    );
}

// ---- slicing ---------------------------------------------------------------------------------------------------------

#[test]
fn the_front_end_is_indifferent_to_input_slicing() {
    // Whatever the slicing, the client does the same: identical output octets, events and result.
    let cfg = named("rdp.test").build().unwrap();
    let run13 = |chunk: usize| {
        let mut c = client(cfg.clone(), 31);
        let mut p = Peer13::new(&c.take_output(), 0x1303, 0x001d);
        let mut flight = p.flight(&[]);
        let mut wire = Vec::new();
        p.tx.write(
            tlskit::record::ContentType::ApplicationData,
            b"hello",
            &mut wire,
        )
        .unwrap();
        flight.extend_from_slice(&wire);
        feed(&mut c, &flight, chunk).unwrap();
        let mut ev = vec![];
        while let Some(e) = c.poll_event() {
            ev.push(e);
        }
        (c.take_output(), ev)
    };
    let run12 = |chunk: usize| {
        let mut c = client(cfg.clone(), 31);
        let mut p = Peer12::new(server12());
        let flight = p.hello_flight(&c.take_output());
        feed(&mut c, &flight, chunk).unwrap();
        let out = c.take_output();
        let (mut wire, _) = p.second_flight(out.clone());
        p.tx.write(
            tlskit::record::ContentType::ApplicationData,
            b"hello",
            &mut wire,
        )
        .unwrap();
        feed(&mut c, &wire, chunk).unwrap();
        let mut ev = vec![];
        while let Some(e) = c.poll_event() {
            ev.push(e);
        }
        (out, ev)
    };
    let whole13 = run13(usize::MAX);
    assert_eq!(
        whole13.1,
        [
            Event::HandshakeComplete,
            Event::ApplicationData(b"hello".to_vec())
        ]
    );
    let whole12 = run12(usize::MAX);
    assert_eq!(
        whole12.1,
        [
            Event::HandshakeComplete,
            Event::ApplicationData(b"hello".to_vec())
        ]
    );
    for chunk in (1..=9).chain([64, 1000]) {
        assert_eq!(run13(chunk), whole13, "TLS 1.3, chunk {chunk}");
        assert_eq!(run12(chunk), whole12, "TLS 1.2, chunk {chunk}");
    }
    // The first octets of the ServerHello alone decide nothing: no error, no output, no version yet.
    let mut c = client(cfg, 31);
    let mut p = Peer12::new(server12());
    let flight = p.hello_flight(&c.take_output());
    c.take_output();
    feed(&mut c, &flight[..9], 1).unwrap();
    assert!(c.version().is_none() && c.take_output().is_empty());
}

// ---- ALPN: the names a DNS over TLS or DNS over HTTPS client offers -----------------------------------------------

/// The `application_layer_protocol_negotiation` data naming `names` (RFC 7301 section 3.1).
fn protocol_names(names: &[&[u8]]) -> Vec<u8> {
    let list: Vec<u8> = names
        .iter()
        .flat_map(|n| [&[n.len() as u8][..], n].concat())
        .collect();
    [&(list.len() as u16).to_be_bytes()[..], &list].concat()
}

fn offering(names: &[&[u8]]) -> Config {
    let mut b = named("example.test");
    b.alpn = names.iter().map(|n| n.to_vec()).collect();
    b.build().unwrap()
}

#[test]
fn a_tls12_answer_of_dot_http11_or_h2_is_offered_and_reported() {
    let all: [&[u8]; 3] = [b"dot", b"http/1.1", b"h2"];
    for (seed, name) in (60..).zip(all) {
        let mut c = client(offering(&all), seed);
        let out = c.take_output();
        assert_eq!(hello_of(&out).ext(16), Some(&protocol_names(&all)[..]));
        let mut p = Peer12::new(server12());
        let flight = p.hello_flight_edit(&out, |sh| {
            sh.exts
                .as_mut()
                .unwrap()
                .push((16, protocol_names(&[name])));
        });
        feed(&mut c, &flight, usize::MAX).unwrap();
        let (wire, _) = p.second_flight(c.take_output());
        feed(&mut c, &wire, usize::MAX).unwrap();
        assert!(c.is_established());
        assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
        assert_eq!(c.alpn_protocol().as_deref(), Some(name));
    }
}

#[test]
fn a_tls13_alpn_answer_the_client_did_not_offer_ends_the_connection() {
    let answer = |offered: &[&[u8]], name: &[u8]| {
        let mut c = client(offering(offered), 70);
        let mut p = Peer13::new(&c.take_output(), 0x1301, 0x001d);
        let flight = p.flight(&[(16, protocol_names(&[name]))]);
        let fed = feed(&mut c, &flight, usize::MAX);
        (fed, c.is_established())
    };
    // The control: the name it offered.
    assert_eq!(answer(&[b"dot"], b"dot"), (Ok(()), true));
    assert_eq!(
        answer(&[b"dot"], b"h2"),
        (Err(Error::Alert(Alert::IllegalParameter)), false)
    );
}
