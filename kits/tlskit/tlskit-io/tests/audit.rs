//! Tests added by the mutation audit of `tlskit-io` (`docs/notes/audit-members.md`): each one kills one or more
//! mutants that the suites of `tcp.rs`, `udp.rs`, `clock.rs` and `entropy.rs` let survive. The drivers are
//! driven here by scripted mock engines (so the exact event order is under the test's control) and, where an
//! engine adapter is the thing under test, by the crate's own engines.

// Test code: short names, long tables, a scripted mock.
#![allow(clippy::pedantic)]

mod support;

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use support::{AcceptAll, NAME};
use tlskit::tls::Event;
use tlskit::{Alert, Error};
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::{DatagramEngine, StreamEngine};
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;
use tlskit_io::udp::UdpDriver;

const T: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------------------------------------------
// Mock engines

#[derive(Default)]
struct MockStream {
    /// Events queued by every `handle_input`.
    per_input: Vec<Event>,
    /// Events queued by `transport_closed`.
    on_closed: Vec<Event>,
    pending: VecDeque<Event>,
    seen: Vec<(usize, u64)>,
    transport_closed_calls: usize,
    sent: Vec<Vec<u8>>,
    out: Vec<u8>,
    closed_out: Vec<u8>,
}

impl StreamEngine for MockStream {
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> tlskit::Result<()> {
        self.seen.push((data.len(), now_ms));
        self.pending.extend(self.per_input.iter().cloned());
        Ok(())
    }
    fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
    fn poll_event(&mut self) -> Option<Event> {
        self.pending.pop_front()
    }
    fn send_application_data(&mut self, data: &[u8]) -> tlskit::Result<()> {
        self.sent.push(data.to_vec());
        self.out.extend_from_slice(data);
        Ok(())
    }
    fn close(&mut self) -> tlskit::Result<()> {
        let c = std::mem::take(&mut self.closed_out);
        self.out.extend_from_slice(&c);
        Ok(())
    }
    fn transport_closed(&mut self) {
        self.transport_closed_calls += 1;
        self.pending.extend(self.on_closed.iter().cloned());
    }
    fn is_established(&self) -> bool {
        true
    }
}

/// A peer that accepts one connection, writes `chunks` (pausing `gap` between them) and then keeps the socket open for
/// `hold` before dropping it.
fn peer(
    chunks: Vec<Vec<u8>>,
    gap: Duration,
    hold: Duration,
) -> (TcpStream, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        for c in chunks {
            std::thread::sleep(gap);
            if s.write_all(&c).is_err() {
                return;
            }
        }
        std::thread::sleep(hold);
    });
    (TcpStream::connect(addr).unwrap(), h)
}

fn driver(
    engine: MockStream,
    chunks: Vec<Vec<u8>>,
    hold: Duration,
) -> (TcpDriver<MockStream>, std::thread::JoinHandle<()>) {
    let (s, h) = peer(chunks, Duration::from_millis(20), hold);
    (TcpDriver::new(engine, s, MonotonicClock::new()).unwrap(), h)
}

fn alert() -> Alert {
    Alert::HandshakeFailure
}

// ---------------------------------------------------------------------------------------------------------------
// The step tables of lib.rs

#[test]
fn handshake_step_reads_each_event_as_documented() {
    let cases: Vec<(Vec<Event>, Result<(), DriveError>)> = vec![
        (vec![Event::HandshakeComplete], Ok(())),
        (
            vec![Event::AlertSent(alert()), Event::HandshakeComplete],
            Ok(()),
        ),
        (
            vec![Event::ApplicationData(vec![1]), Event::HandshakeComplete],
            Ok(()),
        ),
        (vec![Event::PeerClosed], Err(DriveError::Closed)),
        (vec![Event::TruncatedClose], Err(DriveError::Truncated)),
        (
            vec![Event::AuthenticationNeeded],
            Err(DriveError::AuthenticationNeeded),
        ),
        (
            vec![Event::AlertReceived(alert())],
            Err(DriveError::AlertReceived(alert())),
        ),
    ];
    for (events, want) in cases {
        let mock = MockStream {
            per_input: events.clone(),
            ..MockStream::default()
        };
        let (mut d, h) = driver(mock, vec![vec![0]], Duration::from_millis(1200));
        // The peer stays up: an event that did not end the call would show as a timeout, not as a close.
        let got = d.handshake(Duration::from_millis(600));
        assert_eq!(format!("{got:?}"), format!("{want:?}"), "events {events:?}");
        drop(d);
        h.join().unwrap();
    }
}

#[test]
fn recv_step_reads_each_event_as_documented() {
    type Recv = Result<Option<Vec<u8>>, DriveError>;
    let cases: Vec<(Vec<Event>, Recv)> = vec![
        (vec![Event::ApplicationData(vec![7])], Ok(Some(vec![7]))),
        (
            vec![Event::HandshakeComplete, Event::ApplicationData(vec![7])],
            Ok(Some(vec![7])),
        ),
        (
            vec![Event::AlertSent(alert()), Event::ApplicationData(vec![7])],
            Ok(Some(vec![7])),
        ),
        (vec![Event::PeerClosed], Ok(None)),
        (vec![Event::TruncatedClose], Err(DriveError::Truncated)),
        (
            vec![Event::AuthenticationNeeded],
            Err(DriveError::AuthenticationNeeded),
        ),
        (
            vec![Event::AlertReceived(alert())],
            Err(DriveError::AlertReceived(alert())),
        ),
    ];
    for (events, want) in cases {
        let mock = MockStream {
            per_input: events.clone(),
            ..MockStream::default()
        };
        let (mut d, h) = driver(mock, vec![vec![0]], Duration::from_millis(1200));
        let got = d.recv(Duration::from_millis(600));
        assert_eq!(format!("{got:?}"), format!("{want:?}"), "events {events:?}");
        drop(d);
        h.join().unwrap();
    }
}

#[test]
fn every_drive_error_has_its_own_words() {
    assert_eq!(DriveError::Timeout.to_string(), "timed out");
    assert_eq!(
        DriveError::Truncated.to_string(),
        "the transport ended without close_notify"
    );
    assert_eq!(
        DriveError::Closed.to_string(),
        "the peer closed the connection"
    );
    assert_eq!(
        DriveError::AuthenticationNeeded.to_string(),
        "authentication verdict deferred"
    );
    assert!(
        DriveError::AlertReceived(Alert::BadCertificate)
            .to_string()
            .starts_with("the peer sent a fatal alert: ")
    );
    assert!(
        DriveError::Tls(Error::Truncated)
            .to_string()
            .starts_with("TLS error: ")
    );
    let io = std::io::Error::other("boom");
    assert_eq!(DriveError::from(io).to_string(), "socket error: boom");
    assert!(matches!(
        DriveError::from(Error::Truncated),
        DriveError::Tls(Error::Truncated)
    ));
    use std::error::Error as _;
    assert!(DriveError::Timeout.source().is_none());
}

// ---------------------------------------------------------------------------------------------------------------
// The TCP driver

#[test]
fn the_socket_is_set_up_for_latency_and_a_bounded_write() {
    let (d, h) = driver(MockStream::default(), vec![], Duration::from_millis(50));
    assert!(d.stream().nodelay().unwrap(), "Nagle's delay is off");
    assert_eq!(
        d.stream().write_timeout().unwrap(),
        Some(Duration::from_secs(30)),
        "a stalled peer cannot block a write for ever"
    );
    drop(d);
    h.join().unwrap();
}

#[test]
fn input_reaches_the_engine_with_the_drivers_clock() {
    let (mut d, h) = driver(
        MockStream {
            per_input: vec![Event::HandshakeComplete],
            ..MockStream::default()
        },
        vec![vec![1, 2, 3]],
        Duration::from_millis(100),
    );
    std::thread::sleep(Duration::from_millis(150));
    d.handshake(T).unwrap();
    let seen = &d.engine().seen;
    assert_eq!(seen[0].0, 3);
    assert!(seen[0].1 >= 100, "the clock reading, got {}", seen[0].1);
    drop(d);
    h.join().unwrap();
}

#[test]
fn a_transport_the_engine_already_called_truncated_is_reported_once() {
    let mock = MockStream {
        on_closed: vec![Event::TruncatedClose],
        ..MockStream::default()
    };
    // The peer sends nothing and drops: end of stream.
    let (mut d, h) = driver(mock, vec![], Duration::from_millis(0));
    assert_eq!(d.next_event(T).unwrap(), Event::TruncatedClose);
    assert_eq!(d.engine().transport_closed_calls, 1);
    // Exactly once: the next call finds nothing left and says the connection is over.
    assert!(matches!(d.next_event(T), Err(DriveError::Closed)));
    h.join().unwrap();
}

#[test]
fn a_clean_close_is_not_followed_by_a_truncation() {
    let mock = MockStream {
        per_input: vec![Event::PeerClosed],
        ..MockStream::default()
    };
    let (mut d, h) = driver(mock, vec![vec![0]], Duration::from_millis(0));
    assert_eq!(d.next_event(T).unwrap(), Event::PeerClosed);
    // The stream then ends, but the engine said PeerClosed: no truncation event is invented.
    assert!(matches!(d.next_event(T), Err(DriveError::Closed)));
    h.join().unwrap();
}

#[test]
fn an_ended_stream_with_nothing_pending_is_closed_not_a_timeout() {
    let (mut d, h) = driver(MockStream::default(), vec![], Duration::from_millis(0));
    assert_eq!(d.next_event(T).unwrap(), Event::TruncatedClose);
    let start = Instant::now();
    assert!(matches!(d.next_event(T), Err(DriveError::Closed)));
    assert!(start.elapsed() < Duration::from_secs(2));
    h.join().unwrap();
}

#[test]
fn close_shuts_down_the_write_side_after_sending() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = Vec::new();
        // EOF only arrives if the driver shut its write side down; the socket itself stays open on its side.
        s.read_to_end(&mut got).map(|_| got)
    });
    let mock = MockStream {
        closed_out: b"bye".to_vec(),
        ..MockStream::default()
    };
    let mut d = TcpDriver::new(
        mock,
        TcpStream::connect(addr).unwrap(),
        MonotonicClock::new(),
    )
    .unwrap();
    d.close().unwrap();
    assert_eq!(h.join().unwrap().unwrap(), b"bye");
    drop(d);
}

#[test]
fn the_deadline_is_one_for_the_whole_call() {
    // Octets keep arriving, each producing an event the call does not stop at: the call still ends at its deadline.
    let chunks: Vec<Vec<u8>> = (0..60).map(|_| vec![9]).collect();
    for hs in [true, false] {
        let mock = MockStream {
            per_input: vec![if hs {
                Event::ApplicationData(vec![0])
            } else {
                Event::HandshakeComplete
            }],
            ..MockStream::default()
        };
        let (s, h) = peer(
            chunks.clone(),
            Duration::from_millis(50),
            Duration::from_millis(0),
        );
        let mut d = TcpDriver::new(mock, s, MonotonicClock::new()).unwrap();
        let start = Instant::now();
        let r = if hs {
            d.handshake(Duration::from_millis(500)).map(|()| None)
        } else {
            d.recv(Duration::from_millis(500))
        };
        assert!(matches!(r, Err(DriveError::Timeout)), "{r:?}");
        let spent = start.elapsed();
        assert!(spent >= Duration::from_millis(450), "{spent:?}");
        assert!(spent < Duration::from_millis(1500), "{spent:?}");
        drop(d);
        let _ = h.join();
    }
}

#[test]
fn a_read_that_expires_is_a_timeout_and_not_an_io_error() {
    let (mut d, h) = driver(MockStream::default(), vec![], Duration::from_millis(800));
    let r = d.next_event(Duration::from_millis(150));
    assert!(matches!(r, Err(DriveError::Timeout)), "{r:?}");
    drop(d);
    h.join().unwrap();
}

#[test]
fn a_reset_ends_the_stream_like_a_close() {
    // The peer closes with unread data in its receive queue: the operating system answers with a reset.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        drop(s);
    });
    let mut c = TcpStream::connect(addr).unwrap();
    c.write_all(b"unread").unwrap();
    let mut d = TcpDriver::new(
        MockStream::default(),
        c.try_clone().unwrap(),
        MonotonicClock::new(),
    )
    .unwrap();
    let ev = d.next_event(T);
    assert_eq!(ev.unwrap(), Event::TruncatedClose);
    h.join().unwrap();
}

// ---------------------------------------------------------------------------------------------------------------
// The engine adapters

#[test]
fn a_server_that_has_closed_is_not_established() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut d = TcpDriver::new(support::server12(), s, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        assert!(d.engine().is_established());
        assert_eq!(d.recv(T).unwrap(), None);
        let _ = d.close();
        d.engine().is_established()
    });
    let cfg = tlskit::tls12::Config {
        server_name: Some(NAME.into()),
        cipher_suites: vec![tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256],
        groups: vec![tlskit::tls12_msg::NamedGroup::SECP256R1],
        ..tlskit::tls12::Config::default()
    };
    let client =
        tlskit::tls12::Client::new(cfg, Box::new(random::fail_closed().0), AcceptAll).unwrap();
    let mut c = TcpDriver::new(
        client,
        TcpStream::connect(addr).unwrap(),
        MonotonicClock::new(),
    )
    .unwrap();
    c.handshake(T).unwrap();
    assert!(c.engine().is_established());
    c.close().unwrap();
    assert_eq!(c.recv(T).unwrap(), None);
    assert!(
        !c.engine().is_established(),
        "a TLS 1.2 client whose association is over is not established"
    );
    assert!(!h.join().unwrap(), "nor is a TLS 1.2 server");
}

#[test]
fn a_truncated_tls12_association_takes_no_more_data() {
    // The driver tells every engine the transport is gone, the facade and the TLS 1.2 engine included.
    for facade in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut d = TcpDriver::new(support::server12(), s, MonotonicClock::new()).unwrap();
            d.handshake(T).unwrap();
            d.send(b"partial").unwrap();
        });
        let s = TcpStream::connect(addr).unwrap();
        if facade {
            let mut b = tlskit::tls::ConfigBuilder {
                server_name: Some(NAME.into()),
                ..tlskit::tls::Config::builder()
            };
            b.ceiling = tlskit::auth::ProtocolVersion::Tls12;
            b.cipher_suites.retain(|s| !(0x1301..=0x1305).contains(s));
            let c =
                tlskit::tls::Client::new(b.build().unwrap(), random::boxed(), AcceptAll).unwrap();
            let mut d = TcpDriver::new(c, s, MonotonicClock::new()).unwrap();
            d.handshake(T).unwrap();
            assert_eq!(d.recv(T).unwrap().as_deref(), Some(&b"partial"[..]));
            assert!(matches!(d.recv(T), Err(DriveError::Truncated)));
            assert!(d.send(b"late").is_err(), "facade");
            assert!(!d.engine().is_established(), "facade");
        } else {
            let cfg = tlskit::tls12::Config {
                server_name: Some(NAME.into()),
                cipher_suites: vec![tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256],
                groups: vec![tlskit::tls12_msg::NamedGroup::SECP256R1],
                ..tlskit::tls12::Config::default()
            };
            let c = tlskit::tls12::Client::new(cfg, Box::new(random::fail_closed().0), AcceptAll)
                .unwrap();
            let mut d = TcpDriver::new(c, s, MonotonicClock::new()).unwrap();
            d.handshake(T).unwrap();
            assert_eq!(d.recv(T).unwrap().as_deref(), Some(&b"partial"[..]));
            assert!(matches!(d.recv(T), Err(DriveError::Truncated)));
            assert!(d.send(b"late").is_err(), "engine");
            assert!(!d.engine().is_established(), "engine");
        }
        h.join().unwrap();
    }
}

#[test]
fn a_tls13_client_is_told_the_drivers_clock_directly() {
    use tlskit::tls13::{self, Config as Config13};
    // A ticket the server issues after the handshake is stamped with the clock the driver passes, not with zero.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        // The client's clock runs while the server dawdles: the ticket reaches it late.
        std::thread::sleep(Duration::from_millis(300));
        let mut d =
            TcpDriver::new(support::server13_with_tickets(), s, MonotonicClock::new()).unwrap();
        d.handshake(T).unwrap();
        let _ = d.send(b"x");
        let _ = d.recv(Duration::from_millis(500));
    });
    let mut cfg = Config13 {
        server_name: Some(NAME.into()),
        ..Config13::default()
    };
    cfg.extensions
        .push(tls13::ClientExtension::PskKeyExchangeModes(vec![1]));
    let inputs = random::client_inputs(&cfg.key_share_groups, false).unwrap();
    let resume = tls13::ResumeConfig {
        ticket: None,
        now_ms: 0,
        store_tickets: true,
    };
    let client = tls13::Client::new_with_resumption(cfg, inputs, AcceptAll, resume).unwrap();
    let mut c = TcpDriver::new(
        client,
        TcpStream::connect(addr).unwrap(),
        MonotonicClock::new(),
    )
    .unwrap();
    c.handshake(T).unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"x"[..]));
    let mut store = tlskit::resume::MemorySessionStore::new(4, tlskit::resume::Policy12::default());
    assert_eq!(c.engine_mut().store_tickets(&mut store, 0), 1);
    let t = tlskit::resume::SessionStore::take(&mut store, NAME, 1_000_000).expect("a ticket");
    assert!(
        t.received_at_ms() >= 200,
        "stamped {} ms: the driver's reading, not 0",
        t.received_at_ms()
    );
    let _ = c.close();
    h.join().unwrap();
}

#[test]
fn a_tls12_client_reports_a_fatal_alert_as_the_event() {
    // The adapter maps the engine's alert event; a plaintext fatal alert from the server is the shortest way to one.
    let cfg = tlskit::tls12::Config {
        server_name: Some(NAME.into()),
        cipher_suites: vec![tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256],
        groups: vec![tlskit::tls12_msg::NamedGroup::SECP256R1],
        ..tlskit::tls12::Config::default()
    };
    let mut c =
        tlskit::tls12::Client::new(cfg, Box::new(random::fail_closed().0), AcceptAll).unwrap();
    let _ = StreamEngine::take_output(&mut c);
    let _ = StreamEngine::handle_input(&mut c, &[21, 3, 3, 0, 2, 2, 40], 0);
    let mut events = Vec::new();
    while let Some(e) = StreamEngine::poll_event(&mut c) {
        events.push(e);
    }
    assert!(
        events.contains(&Event::AlertReceived(Alert::HandshakeFailure)),
        "{events:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// The UDP driver

#[derive(Default)]
struct MockDgram {
    transmit: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    deadline: Option<u64>,
    closed: bool,
    datagrams: Vec<(u64, usize)>,
    timeouts: Vec<u64>,
    /// Queued by `send_application_data` and `close`.
    on_send: Vec<Vec<u8>>,
    on_close: Vec<Vec<u8>>,
    on_timeout: Vec<Event>,
}

impl DatagramEngine for MockDgram {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> tlskit::Result<()> {
        self.datagrams.push((now_ms, datagram.len()));
        Ok(())
    }
    fn handle_timeout(&mut self, now_ms: u64) -> tlskit::Result<()> {
        self.timeouts.push(now_ms);
        self.deadline = None;
        self.events.extend(self.on_timeout.drain(..));
        Ok(())
    }
    fn next_deadline(&self) -> Option<u64> {
        self.deadline
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.transmit.pop_front()
    }
    fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }
    fn send_application_data(&mut self, _data: &[u8]) -> tlskit::Result<()> {
        self.transmit.extend(self.on_send.drain(..));
        Ok(())
    }
    fn close(&mut self) -> tlskit::Result<()> {
        self.transmit.extend(self.on_close.drain(..));
        Ok(())
    }
    fn is_established(&self) -> bool {
        true
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
}

fn udp_pair() -> (UdpSocket, UdpSocket) {
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    a.connect(b.local_addr().unwrap()).unwrap();
    b.connect(a.local_addr().unwrap()).unwrap();
    (a, b)
}

#[test]
fn a_closed_engine_with_nothing_to_say_is_closed_at_once() {
    let (a, _b) = udp_pair();
    let mock = MockDgram {
        closed: true,
        ..MockDgram::default()
    };
    let mut d = UdpDriver::new(mock, a, MonotonicClock::new()).unwrap();
    let start = Instant::now();
    assert!(matches!(d.next_event(T), Err(DriveError::Closed)));
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_datagram_is_read_whole_and_stamped_with_the_drivers_clock() {
    let (a, b) = udp_pair();
    let mock = MockDgram {
        events: VecDeque::new(),
        ..MockDgram::default()
    };
    let mut d = UdpDriver::new(mock, a, MonotonicClock::new()).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    b.send(&vec![7u8; 4000]).unwrap();
    // Nothing completes the call: it ends at its deadline, after the datagram was read.
    let r = d.next_event(Duration::from_millis(300));
    assert!(matches!(r, Err(DriveError::Timeout)), "{r:?}");
    let seen = &d.engine().datagrams;
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1, 4000, "the whole datagram");
    assert!(seen[0].0 >= 100, "the clock reading, got {}", seen[0].0);
}

#[test]
fn the_engine_timer_is_waited_for_not_the_whole_deadline() {
    let (a, _b) = udp_pair();
    let clock = MonotonicClock::new();
    std::thread::sleep(Duration::from_millis(600));
    let now = clock.now_ms();
    let mock = MockDgram {
        deadline: Some(now + 100),
        on_timeout: vec![Event::HandshakeComplete],
        ..MockDgram::default()
    };
    let mut d = UdpDriver::new(mock, a, clock).unwrap();
    let start = Instant::now();
    assert_eq!(
        d.next_event(Duration::from_secs(10)).unwrap(),
        Event::HandshakeComplete
    );
    let spent = start.elapsed();
    assert!(
        spent < Duration::from_millis(450),
        "slept {spent:?} for a 100 ms timer"
    );
    assert_eq!(d.engine().timeouts.len(), 1);
    assert!(d.engine().timeouts[0] >= now + 100);
}

#[test]
fn a_due_timer_fires_before_any_wait() {
    let (a, _b) = udp_pair();
    let clock = MonotonicClock::new();
    std::thread::sleep(Duration::from_millis(50));
    let mock = MockDgram {
        deadline: Some(0),
        on_timeout: vec![Event::HandshakeComplete],
        ..MockDgram::default()
    };
    let mut d = UdpDriver::new(mock, a, clock).unwrap();
    let start = Instant::now();
    assert_eq!(
        d.next_event(Duration::from_secs(10)).unwrap(),
        Event::HandshakeComplete
    );
    assert!(start.elapsed() < Duration::from_millis(200));
}

#[test]
fn send_and_close_put_their_datagrams_on_the_wire_at_once() {
    let (a, b) = udp_pair();
    b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mock = MockDgram {
        on_send: vec![b"data".to_vec()],
        on_close: vec![b"close".to_vec()],
        ..MockDgram::default()
    };
    let mut d = UdpDriver::new(mock, a, MonotonicClock::new()).unwrap();
    let mut buf = [0u8; 64];
    d.send(b"x").unwrap();
    let n = b
        .recv(&mut buf)
        .expect("send flushes without a later receive call");
    assert_eq!(&buf[..n], b"data");
    d.close().unwrap();
    let n = b.recv(&mut buf).expect("close flushes");
    assert_eq!(&buf[..n], b"close");
}

#[test]
fn a_refused_port_is_a_timeout_not_an_io_error() {
    // On Windows an ICMP port-unreachable surfaces as a reset on a later send or receive; the driver ignores it and
    // waits for its deadline, as the retransmission timer expects.
    let closed = {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    };
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    a.connect(closed).unwrap();
    let mut mock = MockDgram::default();
    for _ in 0..4 {
        mock.transmit.push_back(b"hello".to_vec());
    }
    mock.deadline = Some(MonotonicClock::new().now_ms() + 50);
    let mut d = UdpDriver::new(mock, a, MonotonicClock::new()).unwrap();
    let r = d.handshake(Duration::from_millis(600));
    assert!(matches!(r, Err(DriveError::Timeout)), "{r:?}");
}

#[test]
fn an_unconnected_socket_is_refused_by_the_driver() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(UdpDriver::new(MockDgram::default(), s, MonotonicClock::new()).is_err());
}

// ---------------------------------------------------------------------------------------------------------------
// The datagram adapters, driven in memory

fn pump<A: DatagramEngine, B: DatagramEngine>(
    c: &mut A,
    s: &mut B,
    now: u64,
    drop_client_flight: usize,
) {
    let mut client_flights = 0;
    for _ in 0..40 {
        let mut moved = false;
        while let Some(d) = c.poll_transmit() {
            moved = true;
            // The client's final flight is sent in one burst after the server's; count bursts.
            if drop_client_flight > 0
                && client_flights + 1 >= drop_client_flight
                && c.is_established()
            {
                continue;
            }
            s.handle_datagram(now, &d).unwrap();
        }
        client_flights += 1;
        while let Some(d) = s.poll_transmit() {
            moved = true;
            c.handle_datagram(now, &d).unwrap();
        }
        if !moved {
            break;
        }
    }
}

fn dtls_client(now: u64) -> tlskit::dtls::Client<AcceptAll> {
    let cfg = tlskit::dtls::Config {
        tls: tlskit::tls12::Config {
            server_name: Some(NAME.into()),
            cipher_suites: vec![tlskit::tls12_msg::CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256],
            groups: vec![tlskit::tls12_msg::NamedGroup::SECP256R1],
            ..tlskit::tls12::Config::default()
        },
        timer: support::fast_timer(),
        ..tlskit::dtls::Config::default()
    };
    tlskit::dtls::Client::new(cfg, Box::new(random::fail_closed().0), AcceptAll, now).unwrap()
}

#[test]
fn the_dtls_adapters_report_a_closed_association() {
    let mut c = dtls_client(0);
    let mut s = support::dtls_server();
    pump(&mut c, &mut s, 0, 0);
    assert!(DatagramEngine::is_established(&c));
    assert!(DatagramEngine::is_established(&s));
    assert!(!DatagramEngine::is_closed(&c));
    assert!(!DatagramEngine::is_closed(&s));
    DatagramEngine::close(&mut c).unwrap();
    pump(&mut c, &mut s, 1, 0);
    assert!(DatagramEngine::is_closed(&c), "client");
    assert!(DatagramEngine::is_closed(&s), "server");
}

#[test]
fn the_dtls_server_adapter_hands_on_its_retransmission_timer() {
    let mut c = dtls_client(0);
    let mut s = support::dtls_server();
    // The client's last flight is lost: the server's own timer must be the thing that resends its flight.
    let mut now = 0;
    for _ in 0..8 {
        while let Some(d) = DatagramEngine::poll_transmit(&mut c) {
            if DatagramEngine::next_deadline(&s).is_some() && !DatagramEngine::is_established(&s) {
                // The server already holds a flight and waits for this one: drop it.
                continue;
            }
            DatagramEngine::handle_datagram(&mut s, now, &d).unwrap();
        }
        while let Some(d) = DatagramEngine::poll_transmit(&mut s) {
            DatagramEngine::handle_datagram(&mut c, now, &d).unwrap();
        }
        now += 1;
    }
    let due =
        DatagramEngine::next_deadline(&s).expect("the server waits on the client under a timer");
    assert_eq!(Some(due), tlskit::dtls_server::Server::next_deadline(&s));
    DatagramEngine::handle_timeout(&mut s, due).unwrap();
    assert!(
        DatagramEngine::poll_transmit(&mut s).is_some(),
        "the timer's expiry resends the server's flight"
    );
}
