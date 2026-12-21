//! The TLS 1.2 server and the `tls::Server` front end against a client that controls every octet. See
//! `docs/notes/tls12-server.md` for the engine. Sources: RFC 5246 sections 6.2.1 and 7.2.2, RFC 9846 section 5.1,
//! RFC 6066 section 3, all read through `primarysource`.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod tls12_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tls12_support::{ECDSA256_SECRET, TestAuth, chain, random};
use tlskit::auth::SignatureScheme;
use tlskit::signer::EcdsaSigner;
use tlskit::tls;
use tlskit::tls12::{Config, Handshake, Output};
use tlskit::tls12_server::{Credential, ServerConfig, ServerHandshake, Signer, SignerKind};
use tlskit::wire::Writer;
use tlskit::{Alert, Error, p256};

type Front = tls::Server<EcdsaSigner>;

struct Seq(u8);

impl tls::Random for Seq {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tls::RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

/// An ECDSA signer that counts what it is asked to sign.
struct Counting(EcdsaSigner, Arc<AtomicUsize>);

impl Signer for Counting {
    fn kind(&self) -> SignerKind {
        Signer::kind(&self.0)
    }
    fn schemes(&self) -> &[SignatureScheme] {
        Signer::schemes(&self.0)
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::Relaxed);
        Signer::sign(&mut self.0, scheme, content)
    }
}

fn config(signed: &Arc<AtomicUsize>) -> ServerConfig {
    let key = p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap();
    ServerConfig::new(vec![Credential::ecdhe(
        chain(),
        Box::new(Counting(EcdsaSigner::p256(key), signed.clone())),
    )])
}

fn front() -> Front {
    Front::new(None, Some(config(&Arc::default())), Box::new(Seq(0))).unwrap()
}

// ---- octets -------------------------------------------------------------------------------------------------------

/// A `ClientHello` message this server accepts, with `extra` appended to its extensions.
fn hello_with(extra: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut exts: Vec<(u16, Vec<u8>)> = vec![
        (10, vec![0, 2, 0, 0x1d]),
        (13, vec![0, 2, 4, 3]),
        (23, vec![]),
    ];
    exts.extend_from_slice(extra);
    let mut w = Writer::new();
    w.u16(0x0303);
    w.bytes(&[7; 32]);
    w.u8(0);
    w.u16(2);
    w.u16(0xc02b);
    w.u8(1);
    w.u8(0);
    w.vec16(|w| {
        for (t, d) in &exts {
            w.u16(*t);
            w.vec16(|w| {
                w.bytes(d);
                Ok(())
            })?;
        }
        Ok(())
    })
    .unwrap();
    let body = w.into_vec();
    let n = body.len();
    let mut m = vec![1, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    m.extend_from_slice(&body);
    m
}

fn hello() -> Vec<u8> {
    hello_with(&[])
}

fn record(content_type: u8, fragment: &[u8]) -> Vec<u8> {
    let n = fragment.len();
    let mut r = vec![content_type, 3, 3, (n >> 8) as u8, n as u8];
    r.extend_from_slice(fragment);
    r
}

fn records(message: &[u8], size: usize) -> Vec<u8> {
    message.chunks(size).flat_map(|c| record(22, c)).collect()
}

fn fatal(alert: Alert) -> Vec<u8> {
    record(21, &[2, alert.to_u8()])
}

fn timed(f: impl FnOnce()) -> Duration {
    let t = Instant::now();
    f();
    t.elapsed()
}

// ---- before the version is decided ----------------------------------------------------------------------------------

/// RFC 5246 section 6.2.1: zero-length handshake fragments MUST NOT be sent. Buffered, they would grow without bound:
/// they add nothing to the message whose size is limited.
#[test]
fn empty_handshake_records_before_the_hello_end_the_connection() {
    let mut s = front();
    let r = s.handle_input(&record(22, &[]));
    assert_eq!(r, Err(Error::Alert(Alert::UnexpectedMessage)));
    assert_eq!(s.take_output(), fatal(Alert::UnexpectedMessage));
    assert!(s.is_closed());

    // The same after a first piece of the hello.
    let mut s = front();
    s.handle_input(&record(22, &hello()[..3])).unwrap();
    let r = s.handle_input(&record(22, &[]));
    assert_eq!(r, Err(Error::Alert(Alert::UnexpectedMessage)));
}

/// RFC 5246 section 6.2.1: a plaintext fragment MUST NOT exceed 2^14; refused at the header.
#[test]
fn an_oversize_record_before_the_hello_is_record_overflow() {
    let mut s = front();
    let r = s.handle_input(&[22, 3, 1, 0x40, 0x01]);
    assert_eq!(r, Err(Error::Alert(Alert::RecordOverflow)));
    assert_eq!(s.take_output(), fatal(Alert::RecordOverflow));
}

/// A hello cut into one-octet records and delivered in small pieces is read once, not again from the start at every
/// delivery.
#[test]
fn a_hello_in_tiny_records_is_not_read_again_at_every_delivery() {
    let wire = records(&hello_with(&[(21, vec![0; 30_000])]), 1);
    let once = timed(|| {
        let mut s = front();
        s.handle_input(&wire).unwrap();
        assert!(!s.take_output().is_empty(), "the server's flight");
    });
    let pieces = timed(|| {
        let mut s = front();
        for p in wire.chunks(60) {
            s.handle_input(p).unwrap();
        }
        assert!(!s.take_output().is_empty(), "the server's flight");
    });
    assert!(
        pieces < once * 10 + Duration::from_millis(500),
        "in pieces {pieces:?}, at once {once:?}"
    );
}

// ---- after the version is decided -----------------------------------------------------------------------------------

/// Many small records in one call cost the same as in many calls: the input buffer is not shifted once per record.
#[test]
fn many_records_in_one_call_cost_linear_work() {
    // user_canceled warnings, which the server reads and ignores.
    let flood: Vec<u8> = record(21, &[1, 90]).repeat(200_000);
    let start = || {
        let mut s = front();
        s.handle_input(&records(&hello(), 16_384)).unwrap();
        s
    };
    let mut s = start();
    let pieces = timed(|| {
        for p in flood.chunks(7 * 512) {
            s.handle_input(p).unwrap();
        }
    });
    let mut s = start();
    let once = timed(|| s.handle_input(&flood).unwrap());
    assert!(
        once < pieces * 5 + Duration::from_millis(500),
        "at once {once:?}, in pieces {pieces:?}"
    );
    // A record split across two calls is still reassembled.
    s.handle_input(&flood[..10]).unwrap();
    s.handle_input(&flood[10..14]).unwrap();
}

/// A hello full of distinct empty extensions costs no more than a few times a hello of the same size with one.
#[test]
fn many_extensions_cost_linear_work() {
    let many: Vec<(u16, Vec<u8>)> = (0..16_000).map(|i| (0x1000 + i, vec![])).collect();
    let many = records(&hello_with(&many), 16_384);
    let one = records(&hello_with(&[(21, vec![0; 64_000 - 4])]), 16_384);
    assert_eq!(many.len(), one.len());
    let run = |wire: &[u8]| {
        timed(|| {
            for _ in 0..5 {
                let mut s = front();
                s.handle_input(wire).unwrap();
            }
        })
    };
    let (many_t, one_t) = (run(&many), run(&one));
    assert!(
        many_t < one_t * 4 + Duration::from_millis(500),
        "16000 extensions {many_t:?}, one {one_t:?}"
    );
    // A repeat is still refused, wherever it is.
    let mut twice: Vec<(u16, Vec<u8>)> = (0..100).map(|i| (0x1000 + i, vec![])).collect();
    twice.push((0x1000, vec![]));
    let mut s = front();
    let r = s.handle_input(&records(&hello_with(&twice), 16_384));
    assert!(r.is_err());
    assert_eq!(s.take_output(), fatal(Alert::IllegalParameter));
}

/// RFC 6066 section 3: `HostName` is ASCII. The name reaches the application, which may log it.
#[test]
fn a_server_name_that_is_not_printable_ascii_is_refused() {
    let sni = |name: &[u8]| {
        let mut d = vec![0, name.len() as u8 + 3, 0, 0, name.len() as u8];
        d.extend_from_slice(name);
        records(&hello_with(&[(0, d)]), 16_384)
    };
    for bad in [
        &b"a\r\n250 ok"[..],
        b"a\0.example",
        "\u{e9}.example".as_bytes(),
        b"a b",
        b"\x1b[2J",
    ] {
        let mut s = front();
        assert!(s.handle_input(&sni(bad)).is_err(), "{bad:?}");
        assert_eq!(s.take_output(), fatal(Alert::IllegalParameter), "{bad:?}");
    }
    let mut s = front();
    s.handle_input(&sni(b"mail_1.Example-a.test")).unwrap();
    assert_eq!(s.server_name(), Some("mail_1.Example-a.test"));
}

// ---- renegotiation and signing ------------------------------------------------------------------------------------

fn established(signed: &Arc<AtomicUsize>) -> (ServerHandshake, Vec<u8>) {
    let mut server = ServerHandshake::new(config(signed), random(1)).unwrap();
    let (mut client, first) = Handshake::new(Config::default(), random(2)).unwrap();
    let mut auth = TestAuth::default();
    let mut to_server = Vec::new();
    for o in server.handle_handshake(&first).unwrap() {
        if let Output::Handshake(m) = o {
            to_server.extend(client.handle_handshake(&m, &mut auth).unwrap());
        }
    }
    for o in to_server {
        match o {
            Output::Handshake(m) => {
                server.handle_handshake(&m).unwrap();
            }
            Output::ChangeCipherSpec => {
                server.handle_change_cipher_spec(&[1]).unwrap();
            }
            _ => {}
        }
    }
    assert!(server.accepts_application_data());
    (server, first)
}

/// RFC 5246 section 7.2.2: the server answers a renegotiating `ClientHello` with the warning `no_renegotiation`; a
/// client that goes on asking is cut off, so one record full of hellos cannot make the server write an alert for each.
#[test]
fn a_second_renegotiation_attempt_is_fatal_and_nothing_is_signed_again() {
    let signed = Arc::default();
    let (mut server, first) = established(&signed);
    assert_eq!(signed.load(Ordering::Relaxed), 1);
    let out = server.handle_handshake(&first).unwrap();
    assert!(matches!(
        out[..],
        [Output::Alert {
            fatal: false,
            alert: Alert::NoRenegotiation
        }]
    ));
    assert!(server.accepts_application_data());
    assert!(server.handle_handshake(&first).is_err());
    assert_eq!(server.take_alert(), Some(Alert::UnexpectedMessage));
    assert!(server.is_closed());
    assert_eq!(signed.load(Ordering::Relaxed), 1);
}

#[test]
fn a_second_hello_during_the_handshake_signs_nothing() {
    let signed = Arc::<AtomicUsize>::default();
    let mut server = ServerHandshake::new(config(&signed), random(1)).unwrap();
    server.handle_handshake(&hello()).unwrap();
    assert!(server.handle_handshake(&hello()).is_err());
    assert_eq!(server.take_alert(), Some(Alert::UnexpectedMessage));
    assert_eq!(signed.load(Ordering::Relaxed), 1);
}

// ---- damage -------------------------------------------------------------------------------------------------------

/// Every octet of a first flight damaged in turn, and cut at every length: an error or a wait, never a panic.
#[test]
fn a_damaged_first_flight_never_panics() {
    let sni = vec![0, 4, 0, 0, 1, b'a'];
    let mut wire = records(&hello_with(&[(0, sni), (11, vec![1, 0])]), 40);
    wire.extend(record(22, &[16, 0, 0, 33, 32]));
    wire.extend(record(22, &[9; 32]));
    wire.extend(record(20, &[1]));
    wire.extend(record(22, &[0; 40]));
    let run = |octets: &[u8]| {
        let mut s = front();
        for p in octets.chunks(11) {
            if s.handle_input(p).is_err() {
                break;
            }
        }
        let _ = s.take_output();
        while s.poll_event().is_some() {}
    };
    for i in 0..wire.len() {
        for v in [0, 1, 0x7f, 0xff, wire[i].wrapping_add(1)] {
            let mut bad = wire.clone();
            bad[i] = v;
            run(&bad);
        }
        run(&wire[..i]);
    }
}
