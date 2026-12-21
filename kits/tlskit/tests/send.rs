//! The engines and the facade can be moved to another thread: every public type a connection is made of is `Send`.
//!
//! `fn assert_send<T: Send>()` is a compile-time check: if a type gains an `Rc`, a `RefCell` shared through an `Rc`, a
//! raw pointer or a trait object without a `Send` bound, this file stops compiling. Nothing here runs a handshake;
//! `send_connections_run_on_another_thread` moves a real facade client across a thread boundary.

#![allow(clippy::pedantic, clippy::type_complexity, clippy::too_many_lines)]

mod common;
mod facade_support;
mod tls12_support;

use tlskit::auth::{Authenticator, ServerAuth, Verdict};

/// An authenticator with no state: `Send` by construction, so the generic engines are tested for their own fields.
struct Auth;

impl Authenticator for Auth {
    fn authenticate_server(&mut self, _auth: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
}

fn assert_send<T: Send>() {}

/// A real facade client is built here, moved into another thread, and finishes a TLS 1.3 handshake against the scripted
/// server there; the connection is then moved back and used. (If `Client` were not `Send` this would not compile.)
#[test]
fn send_connections_run_on_another_thread() {
    use facade_support::{client, complete13, named};
    let c = client(named("send.test").build().unwrap(), 21);
    let handle = std::thread::spawn(move || {
        let mut c = c;
        let _peer = complete13(&mut c, 0x1301, 0x001d, usize::MAX);
        c
    });
    let c = handle.join().expect("the thread finished the handshake");
    assert_eq!(c.version(), Some(tlskit::tls::ProtocolVersion::Tls13));
}

#[test]
fn the_facade_and_its_parts_are_send() {
    assert_send::<tlskit::tls::Client<Auth>>();
    assert_send::<tlskit::tls::Config>();
    assert_send::<tlskit::tls::ConfigBuilder>();
    assert_send::<tlskit::tls::SessionStoreHandle>();
    assert_send::<tlskit::tls::FailClosedRandom>();
    assert_send::<tlskit::tls::RandomFailure>();
}

#[test]
fn the_tls12_engines_are_send() {
    assert_send::<tlskit::tls12::Client<Auth>>();
    assert_send::<tlskit::tls12::Handshake>();
    assert_send::<tlskit::tls12_server::ServerConfig>();
    assert_send::<tlskit::tls12_server::Credential>();
}

#[test]
fn the_tls13_engines_are_send() {
    assert_send::<tlskit::tls13::Client<Auth>>();
    assert_send::<tlskit::tls13::Handshake<Auth>>();
    assert_send::<tlskit::tls13_server::ServerConfig>();
}

#[test]
fn the_dtls_engines_are_send() {
    assert_send::<tlskit::dtls::Client<Auth>>();
    assert_send::<tlskit::dtls_cookie::CookieGenerator<tlskit::sha2::Sha256>>();
}

#[test]
fn the_record_layers_and_signers_are_send() {
    assert_send::<tlskit::record::Tls12Sender>();
    assert_send::<tlskit::record::Tls12Receiver>();
    assert_send::<tlskit::record::Tls13Sender>();
    assert_send::<tlskit::record::Tls13Receiver>();
    assert_send::<tlskit::record::DtlsSender>();
    assert_send::<tlskit::record::DtlsReceiver>();
    assert_send::<tlskit::signer::RsaPssSigner>();
    assert_send::<tlskit::signer::RsaPkcs1Signer>();
    assert_send::<tlskit::signer::EcdsaSigner>();
    assert_send::<tlskit::resume::MemorySessionStore>();
}

/// The server engines are `Send`: `tls12_server::{Server, ServerHandshake}` and `dtls_server::Server` hold a
/// `Resumption12` whose `SessionCache12` is a handle over a lock the caller supplies (`SharedCache12`), and
/// `tls13_server::{Server, ServerHandshake}` hold a `Resumption13` whose `TicketLedger` is the same shape
/// (`SharedLedger`); the `no_std` core has no lock of its own (docs/notes/send.md).
#[test]
fn the_server_engines_are_send() {
    assert_send::<tlskit::tls12_server::Server>();
    assert_send::<tlskit::tls12_server::ServerHandshake>();
    assert_send::<tlskit::tls12_server_resume::SessionCache12>();
    assert_send::<tlskit::tls12_server_resume::Resumption12>();
    assert_send::<tlskit::tls13_server::Server<tlskit::signer::EcdsaSigner>>();
    assert_send::<tlskit::tls13_server::ServerHandshake<tlskit::signer::EcdsaSigner>>();
    assert_send::<tlskit::tls13_server_resume::TicketLedger>();
    assert_send::<tlskit::tls13_server_resume::Resumption13>();
    assert_send::<tlskit::dtls_server::Server>();
}
