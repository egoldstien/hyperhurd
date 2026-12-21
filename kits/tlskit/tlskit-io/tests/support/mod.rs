//! Shared test peers: the crate's own servers with a fixed throwaway P-256 key and an opaque "certificate", and an
//! Authenticator that accepts or rejects as told. The point is the I/O, not trust.
#![allow(dead_code)]

use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::dtls_server::{Config as DtlsServerConfig, Server as DtlsServer};
use tlskit::dtls_timer;
use tlskit::p256;
use tlskit::signer::EcdsaSigner;
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
use tlskit::tls13_server::{Server as Server13, ServerConfig as ServerConfig13};
use tlskit_io::random;

pub const NAME: &str = "example.test";

/// Accepts every server: the tests are about octets and timers, not certificates.
pub struct AcceptAll;

impl Authenticator for AcceptAll {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
}

/// Rejects every server with this alert.
pub struct RejectAll(pub Alert);

impl Authenticator for RejectAll {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(self.0)
    }
}

fn chain() -> Vec<Vec<u8>> {
    vec![vec![0x30, 0x03, 0x02, 0x01, 0x00]]
}

fn signer() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap())
}

pub fn server13() -> Server13<EcdsaSigner> {
    let cfg = ServerConfig13 {
        certificate_chain: chain(),
        ..ServerConfig13::default()
    };
    let inputs = random::server_inputs(&cfg.groups).unwrap();
    Server13::new(cfg, inputs, signer()).unwrap()
}

fn server12_config() -> ServerConfig12 {
    ServerConfig12::new(vec![Credential::ecdhe(chain(), Box::new(signer()))])
}

/// A TLS 1.3 test-peer server that issues one resumption ticket after the handshake.
pub fn server13_with_tickets() -> Server13<EcdsaSigner> {
    let (rng, _failure) = random::fail_closed();
    server13()
        .with_resumption(tlskit::tls13_server_resume::Resumption13::new(
            tlskit::tls13_server_resume::TicketKey::new([0x5c; 32]),
            Box::new(rng),
        ))
        .unwrap()
}

pub fn server12() -> Server12 {
    Server12::new(server12_config(), Box::new(random::fail_closed().0)).unwrap()
}

/// Fast timers so a test that needs a retransmission takes a few hundred milliseconds.
pub fn fast_timer() -> dtls_timer::Config {
    dtls_timer::Config {
        initial_ms: 100,
        max_ms: 400,
        max_retransmits: 12,
        ..dtls_timer::Config::default()
    }
}

pub fn dtls_server() -> DtlsServer {
    let mut cfg = DtlsServerConfig::new(server12_config(), b"test-client".to_vec(), [0x5a; 32]);
    cfg.timer = fast_timer();
    DtlsServer::new(cfg, Box::new(random::fail_closed().0)).unwrap()
}
