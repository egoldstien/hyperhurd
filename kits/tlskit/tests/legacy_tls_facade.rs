//! The facade gate of the opt-in legacy TLS 1.0 and 1.1 client: `tls::Config::legacy_tls`, the combined hello, the
//! `Event::LegacyProtocol` warning and the floor. RFC 8996 says these versions MUST NOT be used (decision D12,
//! `docs/notes/legacy-tls.md`). The engine, its loopback and the record layer are `tests/legacy_tls.rs`.

#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::result_large_err,
    clippy::err_expect,
    reason = "test code: casts, ranges and local items are clearer written plainly"
)]

mod common;
mod legacy_support;
use common::Rng;
use legacy_support::*;
use tlskit::auth::ProtocolVersion;
use tlskit::error::{Alert, Error};
use tlskit::exporter::CertSignatureHash;
use tlskit::p256;
use tlskit::resume::{MemorySessionStore, Policy12};
use tlskit::sigverify;
use tlskit::tls::{
    self, Client as Facade, ConfigError, Event as FEvent, ExtendedMainSecret, LegacyTls,
    RandomError,
};
use tlskit::tls10::LegacyVersion;
use tlskit::tls10_server::Server;
use tlskit::tls12_server as s12;

struct FRandom(Rng);

impl tls::Random for FRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        out.copy_from_slice(&self.0.bytes(out.len()));
        Ok(())
    }
}

fn frandom(seed: u64) -> Box<dyn tls::Random + Send> {
    Box::new(FRandom(Rng(seed)))
}

/// A builder with the 1.2 AEAD suites trimmed to the ceiling.
fn builder(ceiling: ProtocolVersion) -> tls::ConfigBuilder {
    let mut b = tls::Config::builder();
    b.ceiling = ceiling;
    if ceiling < ProtocolVersion::Tls13 {
        b.cipher_suites.retain(|s| !(0x1301..=0x1303).contains(s));
    }
    b.server_name = Some("legacy.test".to_owned());
    b
}

fn events(c: &mut Facade<Auth>) -> Vec<FEvent> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

/// The `supported_versions` list of the facade's `ClientHello`, if the extension is there.
fn hello_versions(out: &[u8]) -> Option<Vec<u16>> {
    let rec = &records(out)[0];
    let body = &rec.2[4..];
    let sid = usize::from(body[34]);
    let mut p = 35 + sid;
    let sl = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    p += 2 + sl + 2;
    let el = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    let mut ext = &body[p + 2..p + 2 + el];
    while !ext.is_empty() {
        let t = u16::from_be_bytes([ext[0], ext[1]]);
        let l = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        if t == 43 {
            return Some(
                ext[5..4 + l]
                    .chunks(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect(),
            );
        }
        ext = &ext[4 + l..];
    }
    None
}

fn hello_suites(out: &[u8]) -> Vec<u16> {
    let body = &records(out)[0].2[4..];
    let p = 35 + usize::from(body[34]);
    let sl = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    body[p + 2..p + 2 + sl]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

fn run(c: &mut Facade<Auth>, s: &mut Server) -> Result<(), Error> {
    for _ in 0..40 {
        let from_c = c.take_output();
        let from_s = s.take_output();
        if from_c.is_empty() && from_s.is_empty() {
            return Ok(());
        }
        if !from_c.is_empty() {
            s.handle_input(&from_c)?;
        }
        if !from_s.is_empty() {
            c.handle_input(&from_s)?;
        }
    }
    panic!("no progress");
}

fn server12() -> s12::Server {
    use tlskit::signer::EcdsaSigner;
    let cred = s12::Credential::ecdhe(
        chain(),
        Box::new(EcdsaSigner::p256(
            p256::SecretKey::from_bytes(&EC_SECRET).unwrap(),
        )),
    );
    s12::Server::new(s12::ServerConfig::new(vec![cred]), random(88)).unwrap()
}

fn run12(c: &mut Facade<Auth>, s: &mut s12::Server) {
    for _ in 0..40 {
        let from_c = c.take_output();
        let from_s = s.take_output();
        if from_c.is_empty() && from_s.is_empty() {
            return;
        }
        if !from_c.is_empty() {
            s.handle_input(&from_c).unwrap();
        }
        if !from_s.is_empty() {
            c.handle_input(&from_s).unwrap();
        }
    }
    panic!("no progress");
}

#[test]
fn the_default_configuration_never_offers_or_accepts_tls10_or_tls11() {
    let cfg = tls::Config::builder().build().unwrap();
    assert_eq!(cfg.legacy_tls(), LegacyTls::Refused);
    assert_eq!(cfg.floor(), ProtocolVersion::Tls12);
    let mut c = Facade::new(cfg, frandom(1), Auth::default()).unwrap();
    let out = c.take_output();
    assert_eq!(hello_versions(&out), Some(vec![0x0304, 0x0303]));
    for s in hello_suites(&out) {
        assert!(![0x002f, 0x0035].contains(&s), "no RSA key transport suite");
    }
    // Whatever the builder holds, a floor below TLS 1.2 needs the explicit value.
    for floor in [ProtocolVersion::Tls10, ProtocolVersion::Tls11] {
        let mut b = tls::Config::builder();
        b.floor = floor;
        assert_eq!(b.build().unwrap_err(), ConfigError::LegacyTlsNotAllowed);
        let mut b = builder(ProtocolVersion::Tls11);
        b.floor = floor;
        assert_eq!(b.build().unwrap_err(), ConfigError::LegacyTlsNotAllowed);
    }
    // Allowing it without lowering the floor changes nothing on the wire.
    let mut b = tls::Config::builder();
    b.legacy_tls = LegacyTls::Allowed;
    let mut c = Facade::new(b.build().unwrap(), frandom(1), Auth::default()).unwrap();
    assert_eq!(hello_versions(&c.take_output()), Some(vec![0x0304, 0x0303]));
    // A legacy floor needs a suite those versions can use.
    let mut b = tls::Config::builder();
    b.legacy_tls = LegacyTls::Allowed;
    b.floor = ProtocolVersion::Tls10;
    assert_eq!(
        b.build().unwrap_err(),
        ConfigError::NoSuiteForVersion(ProtocolVersion::Tls10)
    );
    // The ceiling cannot be below the floor, and the RSA key transport flag still gates its suites.
    let mut b = tls::Config::builder().with_legacy_tls(ProtocolVersion::Tls11);
    b.ceiling = ProtocolVersion::Tls10;
    assert_eq!(b.build().unwrap_err(), ConfigError::FloorAboveCeiling);
    let mut b = tls::Config::builder().with_legacy_tls(ProtocolVersion::Tls10);
    b.cipher_suites.push(0x002f);
    assert_eq!(
        b.build().unwrap_err(),
        ConfigError::RsaKeyTransportWithoutFlag(0x002f)
    );
}

#[test]
fn opting_in_lists_the_legacy_versions_and_suites_after_the_current_ones() {
    let cfg = tls::Config::builder()
        .with_legacy_tls(ProtocolVersion::Tls10)
        .build()
        .unwrap();
    assert_eq!(cfg.legacy_tls(), LegacyTls::Allowed);
    assert_eq!(cfg.floor(), ProtocolVersion::Tls10);
    let mut c = Facade::new(cfg, frandom(1), Auth::default()).unwrap();
    let out = c.take_output();
    assert_eq!(
        hello_versions(&out),
        Some(vec![0x0304, 0x0303, 0x0302, 0x0301])
    );
    let suites = hello_suites(&out);
    let pos = |s: u16| suites.iter().position(|x| *x == s).unwrap();
    assert!(
        pos(0x1301) < pos(0xc02f) && pos(0xc02f) < pos(0xc013),
        "AEAD first, CBC-SHA after"
    );
    let cfg = tls::Config::builder()
        .with_legacy_tls(ProtocolVersion::Tls11)
        .build()
        .unwrap();
    let mut c = Facade::new(cfg, frandom(1), Auth::default()).unwrap();
    assert_eq!(
        hello_versions(&c.take_output()),
        Some(vec![0x0304, 0x0303, 0x0302])
    );
    // The legacy extended main secret policy is relaxed by the helper, and only by it (TLS 1.2 keeps its own).
    assert_eq!(
        tls::Config::builder()
            .with_legacy_tls(ProtocolVersion::Tls10)
            .legacy_extended_main_secret,
        ExtendedMainSecret::OfferedAndTolerated
    );
    assert_eq!(
        tls::Config::builder().extended_main_secret,
        ExtendedMainSecret::Required
    );
}

#[test]
fn a_default_client_refuses_a_tls10_or_tls11_server() {
    for max in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        // The default offer plus one CBC suite the legacy test peer serves: the version, not the suite, is refused.
        let mut b = tls::Config::builder();
        b.cipher_suites.push(0xc013);
        let cfg = b.build().unwrap();
        let mut c = Facade::new(cfg, frandom(2), Auth::default()).unwrap();
        let mut s = Server::new(server_config(true, LegacyVersion::Tls10, max), random(3)).unwrap();
        // The server answers the combined hello with a lower version (RFC 2246 section 7.4.1.3).
        let r = run(&mut c, &mut s);
        assert!(r.is_err(), "{r:?}");
        let evs = events(&mut c);
        assert!(
            !evs.iter().any(|e| matches!(e, FEvent::LegacyProtocol(_))),
            "{evs:?}"
        );
        assert!(c.is_closed(), "{r:?} {c:?} {evs:?}");
        assert_ne!(c.version(), Some(ProtocolVersion::Tls10));
        assert_ne!(c.version(), Some(ProtocolVersion::Tls11));
        let out = c.take_output();
        let alert = records(&out)
            .into_iter()
            .find(|r| r.0 == 21)
            .expect("alert");
        assert_eq!(Alert::from_u8(alert.2[1]), Alert::ProtocolVersion);
    }
}

#[test]
fn an_opted_in_client_negotiates_tls10_and_tls11_with_a_warning_first() {
    for ceiling in [
        ProtocolVersion::Tls13,
        ProtocolVersion::Tls12,
        ProtocolVersion::Tls11,
    ] {
        for server_max in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
            let mut b = builder(ceiling).with_legacy_tls(ProtocolVersion::Tls10);
            b.ceiling = ceiling;
            b.cipher_suites
                .retain(|s| ceiling >= ProtocolVersion::Tls13 || !(0x1301..=0x1303).contains(s));
            let cfg = b.build().unwrap();
            let mut c = Facade::new(cfg, frandom(5), Auth::default()).unwrap();
            let mut s = Server::new(
                server_config(true, LegacyVersion::Tls10, server_max),
                random(6),
            )
            .unwrap();
            run(&mut c, &mut s).unwrap_or_else(|e| panic!("{ceiling:?} {server_max:?}: {e:?}"));
            let want = server_max.protocol();
            assert_eq!(c.version(), Some(want));
            let evs = events(&mut c);
            assert_eq!(
                evs[0],
                FEvent::LegacyProtocol(want),
                "the warning is first: {evs:?}"
            );
            assert_eq!(
                evs.iter()
                    .filter(|e| matches!(e, FEvent::LegacyProtocol(_)))
                    .count(),
                1
            );
            assert!(evs.contains(&FEvent::HandshakeComplete));
            assert!(c.is_established());
            assert_eq!(c.cipher_suite(), Some(0xc013));
            assert_eq!(c.signature_scheme(), Some(sigverify::LEGACY_RSA_MD5_SHA1));
            assert_eq!(c.named_group(), Some(0x0017));
            assert!(c.legacy_main_secret().is_some());
            assert!(c.tls12_main_secret().is_none() && c.tls13_secrets().is_none());
            assert_eq!(c.extended_main_secret(), Some(true));
            assert!(!c.resumed());
            assert_eq!(c.peer_certificates(), chain());
            // Data both ways, and the things TLS 1.0 and 1.1 do not have.
            c.send_application_data(b"over a deprecated protocol")
                .unwrap();
            s.handle_input(&c.take_output()).unwrap();
            assert_eq!(
                data_of(std::iter::from_fn(|| s.poll_event())),
                b"over a deprecated protocol"
            );
            s.send_application_data(b"reply").unwrap();
            c.handle_input(&s.take_output()).unwrap();
            let got: Vec<u8> = events(&mut c)
                .into_iter()
                .filter_map(|e| match e {
                    FEvent::ApplicationData(d) => Some(d),
                    _ => None,
                })
                .flatten()
                .collect();
            assert_eq!(got, b"reply");
            assert_eq!(
                c.export_keying_material(b"EXPERIMENTAL x", None, 8)
                    .unwrap()
                    .len(),
                8
            );
            assert!(matches!(c.key_update(true), Err(Error::Unsupported(_))));
            c.close().unwrap();
            s.handle_input(&c.take_output()).unwrap();
            c.handle_input(&s.take_output()).unwrap();
            assert!(c.is_closed());
        }
    }
}

#[test]
fn an_opted_in_client_still_gets_tls12_from_a_tls12_server_without_a_warning() {
    for ceiling in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let b = builder(ceiling).with_legacy_tls(ProtocolVersion::Tls10);
        let mut c = Facade::new(b.build().unwrap(), frandom(7), Auth::default()).unwrap();
        let mut s = server12();
        run12(&mut c, &mut s);
        assert_eq!(c.version(), Some(ProtocolVersion::Tls12), "{ceiling:?}");
        let evs = events(&mut c);
        assert!(
            !evs.iter().any(|e| matches!(e, FEvent::LegacyProtocol(_))),
            "{evs:?}"
        );
        assert!(evs.contains(&FEvent::HandshakeComplete));
        assert!(c.legacy_main_secret().is_none());
    }
}

#[test]
fn the_floor_is_enforced_by_the_facade() {
    // Floor TLS 1.1: a TLS 1.0 server is refused with protocol_version and no warning.
    let b = builder(ProtocolVersion::Tls12).with_legacy_tls(ProtocolVersion::Tls11);
    let mut c = Facade::new(b.build().unwrap(), frandom(8), Auth::default()).unwrap();
    let mut s = Server::new(
        server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls10),
        random(9),
    )
    .unwrap();
    let r = run(&mut c, &mut s);
    // The facade does not hand a version below its floor to the legacy engine: the error is the TLS 1.2 engine's.
    assert!(
        matches!(r, Err(Error::Invalid(m)) if m.contains("not TLS 1.2")),
        "{r:?}"
    );
    let evs = events(&mut c);
    assert!(
        !evs.iter().any(|e| matches!(e, FEvent::LegacyProtocol(_))),
        "{evs:?}"
    );
    let out = c.take_output();
    let alert = records(&out).into_iter().find(|r| r.0 == 21).unwrap();
    assert_eq!(Alert::from_u8(alert.2[1]), Alert::ProtocolVersion);
}

#[test]
fn a_downgrade_sentinel_from_a_server_that_chose_tls11_is_refused_by_the_combined_client() {
    struct Tail(Rng);
    impl tlskit::tls12::Random for Tail {
        fn fill(&mut self, out: &mut [u8]) {
            out.copy_from_slice(&self.0.bytes(out.len()));
            if out.len() == 32 {
                out[24..].copy_from_slice(b"DOWNGRD\x00");
            }
        }
    }
    let b = builder(ProtocolVersion::Tls13).with_legacy_tls(ProtocolVersion::Tls10);
    let mut c = Facade::new(b.build().unwrap(), frandom(10), Auth::default()).unwrap();
    let mut s = Server::new(
        server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11),
        Box::new(Tail(Rng(5))),
    )
    .unwrap();
    assert!(run(&mut c, &mut s).is_err());
    let alert = records(&c.take_output())
        .into_iter()
        .find(|r| r.0 == 21)
        .unwrap();
    assert_eq!(Alert::from_u8(alert.2[1]), Alert::IllegalParameter);
    assert!(
        !events(&mut c)
            .iter()
            .any(|e| matches!(e, FEvent::HandshakeComplete))
    );
}

#[test]
fn the_extended_main_secret_policy_reaches_the_legacy_engine() {
    // A server that does not agree to the extended master secret: `Required` refuses it, `OfferedAndTolerated` accepts it.
    for (policy, completes) in [
        (ExtendedMainSecret::Required, false),
        (ExtendedMainSecret::OfferedAndTolerated, true),
    ] {
        let mut b = builder(ProtocolVersion::Tls13).with_legacy_tls(ProtocolVersion::Tls10);
        b.legacy_extended_main_secret = policy;
        let mut c = Facade::new(b.build().unwrap(), frandom(12), Auth::default()).unwrap();
        let mut sc = server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11);
        sc.extended_master_secret = false;
        let mut s = Server::new(sc, random(13)).unwrap();
        let r = run(&mut c, &mut s);
        assert_eq!(r.is_ok(), completes, "{policy:?}: {r:?}");
        if completes {
            assert_eq!(c.extended_main_secret(), Some(false));
        } else {
            let alert = records(&c.take_output())
                .into_iter()
                .find(|r| r.0 == 21)
                .unwrap();
            assert_eq!(Alert::from_u8(alert.2[1]), Alert::HandshakeFailure);
        }
    }
}

// ---- resumption, client certificates and exporters through the facade ----------------------------------------------

/// The facade's three ways to a legacy engine: the legacy-only client, the TLS 1.2 ceiling and the combined hello.
const CEILINGS: [ProtocolVersion; 3] = [
    ProtocolVersion::Tls11,
    ProtocolVersion::Tls12,
    ProtocolVersion::Tls13,
];

fn legacy_builder(ceiling: ProtocolVersion) -> tls::ConfigBuilder {
    let mut b = builder(ceiling);
    if ceiling < ProtocolVersion::Tls12 {
        b.cipher_suites.clear();
    }
    b.with_legacy_tls(ProtocolVersion::Tls10)
}

fn resuming_config(ceiling: ProtocolVersion, store: &tls::SessionStoreHandle) -> tls::Config {
    let mut b = legacy_builder(ceiling);
    b.resumption = true;
    b.session_store = Some(store.clone());
    b.build().unwrap()
}

#[test]
fn the_facade_resumes_a_legacy_session() {
    for ceiling in CEILINGS {
        for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
            let store =
                common::Locked::new(MemorySessionStore::new(4, Policy12::default())).handle();
            let server = || Server::new(server_config(true, version, version), random(51)).unwrap();
            let cfg = resuming_config(ceiling, &store);
            let mut c = Facade::new_at(cfg.clone(), frandom(50), Auth::default(), 1_000).unwrap();
            let mut s = server();
            run(&mut c, &mut s).unwrap();
            assert!(
                c.is_established() && !c.resumed(),
                "{ceiling:?} {version:?}"
            );
            let session = s.session().unwrap();

            let mut c = Facade::new_at(cfg.clone(), frandom(52), Auth::default(), 2_000).unwrap();
            let mut s = server().with_session(session);
            run(&mut c, &mut s).unwrap();
            assert!(c.is_established() && s.is_established());
            assert!(c.resumed() && s.resumed(), "{ceiling:?} {version:?}");
            assert_eq!(c.version(), Some(version.protocol()));
            assert!(matches!(
                events(&mut c).first(),
                Some(FEvent::LegacyProtocol(_))
            ));
            let session = s.session().unwrap();
            // A fatal alert of the caller's takes the session out of the store.
            c.abort_with_alert(Alert::InternalError).unwrap();
            let mut c = Facade::new_at(cfg, frandom(53), Auth::default(), 3_000).unwrap();
            let mut s = server().with_session(session);
            run(&mut c, &mut s).unwrap();
            assert!(
                c.is_established() && !c.resumed(),
                "{ceiling:?} {version:?}"
            );
        }
    }
}

#[test]
fn a_legacy_session_without_the_extension_stays_out_of_a_combined_hello() {
    let store = common::Locked::new(MemorySessionStore::new(4, Policy12::default())).handle();
    let server = || {
        let mut sc = server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls10);
        sc.extended_master_secret = false;
        sc.resume_without_extended_master_secret = true;
        Server::new(sc, random(61)).unwrap()
    };
    let config = |ceiling| {
        let mut b = legacy_builder(ceiling);
        b.resumption = true;
        b.session_store = Some(store.clone());
        b.session_policy = Policy12 {
            allow_legacy_without_ems: true,
            ..Policy12::default()
        };
        b.build().unwrap()
    };
    let legacy_only = config(ProtocolVersion::Tls11);
    let mut c = Facade::new_at(legacy_only.clone(), frandom(60), Auth::default(), 0).unwrap();
    let mut s = server();
    run(&mut c, &mut s).unwrap();
    let session = s.session().unwrap();
    // The combined hello carries `extended_master_secret` for TLS 1.2, so it must not name this session.
    let mut c = Facade::new_at(
        config(ProtocolVersion::Tls12),
        frandom(62),
        Auth::default(),
        0,
    )
    .unwrap();
    assert_eq!(c.take_output()[5 + 4 + 34], 0, "no session id");
    // The legacy-only client resumes it.
    let mut c = Facade::new_at(legacy_only, frandom(63), Auth::default(), 0).unwrap();
    let mut s = server().with_session(session);
    run(&mut c, &mut s).unwrap();
    assert!(c.resumed());
}

#[test]
fn the_facade_answers_a_legacy_certificate_request() {
    for ceiling in CEILINGS {
        let version = LegacyVersion::Tls11;
        let server = || {
            let mut sc = server_config(true, version, version);
            sc.client_auth = Some(client_auth_request(
                sigverify::LEGACY_RSA_MD5_SHA1,
                tlskit::auth::ClientAuthMode::Required,
            ));
            let (judge, judged) = judge();
            let s = Server::new(sc, random(71))
                .unwrap()
                .with_client_authenticator(judge);
            (s, judged)
        };
        let cfg = legacy_builder(ceiling).build().unwrap();
        let mut c = Facade::new(cfg, frandom(70), Auth::default()).unwrap();
        c.set_client_credentials(vec![client_credential(true)]);
        let (mut s, judged) = server();
        run(&mut c, &mut s).unwrap();
        assert!(c.is_established(), "{ceiling:?}");
        assert_eq!(
            c.client_signature_scheme(),
            Some(sigverify::LEGACY_RSA_MD5_SHA1)
        );
        assert_eq!(judged.lock().unwrap().len(), 1);
        // The configured policy reaches the legacy engine.
        let mut b = legacy_builder(ceiling);
        b.certificate_request = tlskit::auth::CertificateRequestPolicy::Abort(Alert::AccessDenied);
        let mut c = Facade::new(b.build().unwrap(), frandom(72), Auth::default()).unwrap();
        let (mut s, _) = server();
        assert!(run(&mut c, &mut s).is_err(), "{ceiling:?}");
        let out = c.take_output();
        let alert = records(&out).into_iter().find(|r| r.0 == 21).unwrap();
        assert_eq!(Alert::from_u8(alert.2[1]), Alert::AccessDenied);
    }
}

#[test]
fn the_facade_exports_from_a_legacy_connection() {
    for ceiling in CEILINGS {
        for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
            let cfg = legacy_builder(ceiling).build().unwrap();
            let mut c = Facade::new(cfg, frandom(80), Auth::default()).unwrap();
            let mut s = Server::new(server_config(true, version, version), random(81)).unwrap();
            run(&mut c, &mut s).unwrap();
            let v = c
                .export_keying_material(b"EXPORTER-Channel-Binding", Some(b""), 32)
                .unwrap();
            assert_eq!(c.tls_exporter_channel_binding().unwrap()[..], v[..]);
            assert!(c.tls_server_end_point(CertSignatureHash::Sha256).is_some());
        }
    }
    // Without the extended master secret there is no binding.
    let version = LegacyVersion::Tls10;
    let mut sc = server_config(true, version, version);
    sc.extended_master_secret = false;
    let cfg = legacy_builder(ProtocolVersion::Tls13).build().unwrap();
    let mut c = Facade::new(cfg, frandom(82), Auth::default()).unwrap();
    let mut s = Server::new(sc, random(83)).unwrap();
    run(&mut c, &mut s).unwrap();
    assert!(matches!(
        c.tls_exporter_channel_binding(),
        Err(Error::Unsupported(_))
    ));
    assert!(
        c.export_keying_material_without_ems(b"EXPERIMENTAL x", None, 8)
            .is_ok()
    );
}
