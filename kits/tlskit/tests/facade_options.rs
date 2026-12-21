//! Options of the `tls` facade that gate a peer class: `TLS_FALLBACK_SCSV` on a retry (RFC 7507 section 4, ROADMAP row
//! "The `tls` facade has an option to add `TLS_FALLBACK_SCSV`") and the split of the extended main secret policy
//! between TLS 1.2 and the legacy versions. The mutation record is `docs/notes/mutations-facade-options.md`.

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
use tlskit::p256;
use tlskit::tls::{self, Client as Facade, ConfigError, ExtendedMainSecret, RandomError};
use tlskit::tls10::LegacyVersion;
use tlskit::tls10_server::Server;
use tlskit::tls12_server as s12;

const SCSV: u16 = 0x5600;
const RENEG_SCSV: u16 = 0x00ff;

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

/// A builder whose suites fit the ceiling.
fn builder(ceiling: ProtocolVersion) -> tls::ConfigBuilder {
    let mut b = tls::Config::builder();
    b.ceiling = ceiling;
    if ceiling < ProtocolVersion::Tls13 {
        b.cipher_suites.retain(|s| !(0x1301..=0x1303).contains(s));
    }
    b.server_name = Some("legacy.test".to_owned());
    b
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

fn server12(tls13_capable: bool) -> s12::Server {
    use tlskit::signer::EcdsaSigner;
    let cred = s12::Credential::ecdhe(
        chain(),
        Box::new(EcdsaSigner::p256(
            p256::SecretKey::from_bytes(&EC_SECRET).unwrap(),
        )),
    );
    let mut cfg = s12::ServerConfig::new(vec![cred]);
    cfg.tls13_capable = tls13_capable;
    s12::Server::new(cfg, random(88)).unwrap()
}

fn run12(c: &mut Facade<Auth>, s: &mut s12::Server) -> Result<(), Error> {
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

fn run10(c: &mut Facade<Auth>, s: &mut Server) -> Result<(), Error> {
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

fn alert_of(out: &[u8]) -> Option<Alert> {
    records(out)
        .into_iter()
        .find(|r| r.0 == 21)
        .map(|r| Alert::from_u8(r.2[1]))
}

/// The suite list of the hello without the signalling values, and the position of `SCSV` in the full list.
fn plain_suites(s: &[u16]) -> Vec<u16> {
    s.iter()
        .copied()
        .filter(|x| *x != SCSV && *x != RENEG_SCSV)
        .collect()
}

// ---------------------------------------------------------------------------------------------------- RFC 7507

/// RFC 7507 section 4: the value is added after every suite the client means to negotiate, in each hello the facade
/// builds (TLS 1.2 ceiling, TLS 1.2 ceiling with the legacy floor, legacy-only), and only when the option is set.
#[test]
fn tls_facade_fallback_scsv_is_added_last_and_only_on_request() {
    let cases: Vec<(&str, tls::ConfigBuilder)> = vec![
        ("tls12", builder(ProtocolVersion::Tls12)),
        (
            "tls12 with legacy floor",
            builder(ProtocolVersion::Tls12).with_legacy_tls(ProtocolVersion::Tls10),
        ),
        (
            "legacy only",
            builder(ProtocolVersion::Tls11).with_legacy_tls(ProtocolVersion::Tls10),
        ),
    ];
    for (why, b) in cases {
        let off = {
            let mut c =
                Facade::new(b.clone().build().unwrap(), frandom(1), Auth::default()).unwrap();
            hello_suites(&c.take_output())
        };
        assert!(!off.contains(&SCSV), "{why}: off by default {off:04x?}");
        let mut on_b = b;
        on_b.fallback_scsv = true;
        let cfg = on_b.build().unwrap();
        assert!(cfg.fallback_scsv(), "{why}");
        let mut c = Facade::new(cfg, frandom(1), Auth::default()).unwrap();
        let on = hello_suites(&c.take_output());
        let at = on.iter().position(|x| *x == SCSV).expect(why);
        assert!(
            on[at..].iter().all(|x| *x == SCSV || *x == RENEG_SCSV),
            "{why}: only signalling values follow it: {on:04x?}"
        );
        assert_eq!(plain_suites(&on), plain_suites(&off), "{why}: same suites");
        assert_eq!(on.iter().filter(|x| **x == SCSV).count(), 1, "{why}");
    }
}

/// RFC 7507 section 4: a client that sends its highest version MUST NOT include the value, so a TLS 1.3 ceiling (the
/// combined hello offers the client's highest) is a configuration error, not a silent drop. The retry lowers the ceiling.
#[test]
fn tls_facade_fallback_scsv_with_a_tls13_ceiling_is_refused() {
    let mut b = builder(ProtocolVersion::Tls13);
    b.fallback_scsv = true;
    assert_eq!(
        b.build().unwrap_err(),
        ConfigError::FallbackScsvAtHighestVersion
    );
    let mut b = builder(ProtocolVersion::Tls13).with_legacy_tls(ProtocolVersion::Tls10);
    b.fallback_scsv = true;
    assert_eq!(
        b.build().unwrap_err(),
        ConfigError::FallbackScsvAtHighestVersion
    );
    // The default builder never has it.
    assert!(!tls::Config::builder().build().unwrap().fallback_scsv());
}

/// RFC 7507 section 3 and 4 end to end: a TLS 1.2 retry that carries the value is refused by a server that could
/// have done TLS 1.3 (`inappropriate_fallback`, which the caller sees as `Error::Alert`), the same retry without the
/// value is served, and a server that tops out at TLS 1.2 ignores the value.
#[test]
fn tls_facade_fallback_scsv_meets_the_server_check() {
    let mut b = builder(ProtocolVersion::Tls12);
    b.fallback_scsv = true;
    let mut c = Facade::new(b.build().unwrap(), frandom(2), Auth::default()).unwrap();
    let mut s = server12(true);
    s.handle_input(&c.take_output()).unwrap_err();
    // The server's fatal alert, as the caller's client receives it.
    let e = c.handle_input(&s.take_output()).unwrap_err();
    assert_eq!(e, Error::Alert(Alert::InappropriateFallback));
    assert!(!c.is_established());
    // Without the value the same server completes.
    let mut c = Facade::new(
        builder(ProtocolVersion::Tls12).build().unwrap(),
        frandom(2),
        Auth::default(),
    )
    .unwrap();
    let mut s = server12(true);
    run12(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    // A server without TLS 1.3 has nothing to protect: the value is ignored and never selected.
    let mut b = builder(ProtocolVersion::Tls12);
    b.fallback_scsv = true;
    let mut c = Facade::new(b.build().unwrap(), frandom(2), Auth::default()).unwrap();
    let mut s = server12(false);
    run12(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    assert_ne!(c.cipher_suite(), Some(SCSV));
}

/// The legacy hellos carry the value too, and a TLS 1.1 server that does not know it completes the handshake.
#[test]
fn tls_facade_fallback_scsv_in_the_legacy_hellos() {
    for ceiling in [ProtocolVersion::Tls11, ProtocolVersion::Tls12] {
        let mut b = builder(ceiling).with_legacy_tls(ProtocolVersion::Tls10);
        b.fallback_scsv = true;
        let mut c = Facade::new(b.build().unwrap(), frandom(3), Auth::default()).unwrap();
        let mut sc = server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11);
        sc.extended_master_secret = true;
        let mut s = Server::new(sc, random(4)).unwrap();
        run10(&mut c, &mut s).unwrap();
        assert!(c.is_established(), "{ceiling:?}");
        assert!(matches!(
            c.version(),
            Some(ProtocolVersion::Tls10 | ProtocolVersion::Tls11)
        ));
    }
}

// ---------------------------------------------------------------------------------------------------- EMS split

/// Rewrites the first `ServerHello` of a server flight so that it carries no `extended_master_secret` (a peer that
/// does not know the extension). The transcript the server hashed no longer matches, which matters only after the
/// point the tests look at: the `ServerHello` itself.
fn strip_server_hello_ems(flight: &[u8]) -> Vec<u8> {
    let rec = records(flight);
    let (typ, ver, frag) = &rec[0];
    assert_eq!(*typ, 22);
    assert_eq!(frag[0], 2, "ServerHello first");
    let len = (usize::from(frag[1]) << 16) | (usize::from(frag[2]) << 8) | usize::from(frag[3]);
    let body = &frag[4..4 + len];
    let sid = usize::from(body[34]);
    let after_suite = 35 + sid + 2 + 1; // session id, suite, compression
    let ext_len = usize::from(u16::from_be_bytes([
        body[after_suite],
        body[after_suite + 1],
    ]));
    let mut ext = &body[after_suite + 2..after_suite + 2 + ext_len];
    let mut kept = Vec::new();
    let mut removed = false;
    while !ext.is_empty() {
        let t = u16::from_be_bytes([ext[0], ext[1]]);
        let l = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        if t == 23 {
            removed = true;
        } else {
            kept.extend_from_slice(&ext[..4 + l]);
        }
        ext = &ext[4 + l..];
    }
    assert!(removed, "the test server agreed to the extension");
    let mut nb = body[..after_suite].to_vec();
    nb.extend_from_slice(&(kept.len() as u16).to_be_bytes());
    nb.extend_from_slice(&kept);
    let mut msg = vec![
        2,
        (nb.len() >> 16) as u8,
        (nb.len() >> 8) as u8,
        nb.len() as u8,
    ];
    msg.extend_from_slice(&nb);
    msg.extend_from_slice(&frag[4 + len..]);
    let mut out = vec![22];
    out.extend_from_slice(&ver.to_be_bytes());
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(&msg);
    for (t, v, f) in &rec[1..] {
        out.push(*t);
        out.extend_from_slice(&v.to_be_bytes());
        out.extend_from_slice(&(f.len() as u16).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// `with_legacy_tls` relaxes the extended main secret for TLS 1.0 and 1.1 only: a TLS 1.2 server that does not agree
/// to the extension is still refused under the default `Required`, with the legacy versions allowed, and tolerated
/// only when the TLS 1.2 policy itself says so.
#[test]
fn legacy_opt_in_keeps_the_tls12_extended_main_secret_policy() {
    // `None`: the policy the helper left (nothing set by hand), which is the default `Required`.
    for (policy, tolerated) in [
        (None, false),
        (Some(ExtendedMainSecret::Required), false),
        (Some(ExtendedMainSecret::OfferedAndTolerated), true),
    ] {
        let mut b = builder(ProtocolVersion::Tls13).with_legacy_tls(ProtocolVersion::Tls10);
        if let Some(p) = policy {
            b.extended_main_secret = p;
        }
        let cfg = b.build().unwrap();
        assert_eq!(
            cfg.extended_main_secret(),
            policy.unwrap_or(ExtendedMainSecret::Required)
        );
        assert_eq!(
            cfg.legacy_extended_main_secret(),
            ExtendedMainSecret::OfferedAndTolerated
        );
        let mut c = Facade::new(cfg, frandom(5), Auth::default()).unwrap();
        let mut s = server12(false);
        s.handle_input(&c.take_output()).unwrap();
        let flight = strip_server_hello_ems(&s.take_output());
        let r = c.handle_input(&flight);
        if tolerated {
            assert!(r.is_ok(), "{policy:?}: {r:?}");
        } else {
            assert!(
                matches!(r, Err(Error::Invalid(m)) if m.contains("extended_master_secret")),
                "{policy:?}: {r:?}"
            );
            assert_eq!(alert_of(&c.take_output()), Some(Alert::HandshakeFailure));
        }
    }
}

/// The helper relaxes the legacy policy and nothing else; the legacy policy governs a TLS 1.0 or 1.1 server that does
/// not agree, independently of the TLS 1.2 one.
#[test]
fn legacy_extended_main_secret_policy_governs_the_legacy_engine_only() {
    let plain = tls::Config::builder().build().unwrap();
    assert_eq!(plain.extended_main_secret(), ExtendedMainSecret::Required);
    assert_eq!(
        plain.legacy_extended_main_secret(),
        ExtendedMainSecret::Required
    );
    let helper = tls::Config::builder().with_legacy_tls(ProtocolVersion::Tls10);
    assert_eq!(helper.extended_main_secret, ExtendedMainSecret::Required);
    assert_eq!(
        helper.legacy_extended_main_secret,
        ExtendedMainSecret::OfferedAndTolerated
    );
    for (legacy, tls12, completes) in [
        // The TLS 1.2 policy is irrelevant to a TLS 1.0 server.
        (
            ExtendedMainSecret::Required,
            ExtendedMainSecret::OfferedAndTolerated,
            false,
        ),
        (
            ExtendedMainSecret::OfferedAndTolerated,
            ExtendedMainSecret::Required,
            true,
        ),
    ] {
        let mut b = builder(ProtocolVersion::Tls13).with_legacy_tls(ProtocolVersion::Tls10);
        b.legacy_extended_main_secret = legacy;
        b.extended_main_secret = tls12;
        let mut c = Facade::new(b.build().unwrap(), frandom(6), Auth::default()).unwrap();
        let mut sc = server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11);
        sc.extended_master_secret = false;
        let mut s = Server::new(sc, random(7)).unwrap();
        let r = run10(&mut c, &mut s);
        assert_eq!(r.is_ok(), completes, "{legacy:?}/{tls12:?}: {r:?}");
        if completes {
            assert_eq!(c.extended_main_secret(), Some(false));
            assert!(matches!(
                c.version(),
                Some(ProtocolVersion::Tls10 | ProtocolVersion::Tls11)
            ));
        }
    }
}
