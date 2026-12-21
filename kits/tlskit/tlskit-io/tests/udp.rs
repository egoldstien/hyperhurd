//! The `tlskit-io` UDP driver rows: the crate's DTLS 1.2 client and server test peer, both driven by `UdpDriver`,
//! across a relay thread on 127.0.0.1 that drops chosen datagrams, so the retransmission timer must fire.

mod support;

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use support::{AcceptAll, NAME, RejectAll};
use tlskit::auth::Authenticator;
use tlskit::dtls::{self, Client as DtlsClient};
use tlskit::tls12::Config as Config12;
use tlskit::tls12_msg::{CipherSuite, NamedGroup as Group12};
use tlskit::{Alert, Error};
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::udp::UdpDriver;

const T: Duration = Duration::from_secs(10);

/// A datagram relay between a client and a server. `drop_c2s` and `drop_s2c` say, for the n-th datagram (from 0) in
/// that direction, whether to drop it.
struct Relay {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    dropped: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl Relay {
    fn new(
        server: SocketAddr,
        server_side: UdpSocket,
        drop_c2s: fn(usize) -> bool,
        drop_s2c: fn(usize) -> bool,
    ) -> Self {
        let front = UdpSocket::bind("127.0.0.1:0").unwrap();
        front.set_nonblocking(true).unwrap();
        let addr = front.local_addr().unwrap();
        server_side.connect(server).unwrap();
        server_side.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (st, dr) = (stop.clone(), dropped.clone());
        let thread = std::thread::spawn(move || {
            let (mut n_c2s, mut n_s2c) = (0, 0);
            let mut client: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65_536];
            while !st.load(Ordering::Relaxed) {
                if let Ok((n, from)) = front.recv_from(&mut buf) {
                    client = Some(from);
                    if drop_c2s(n_c2s) {
                        dr.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let _ = server_side.send(&buf[..n]);
                    }
                    n_c2s += 1;
                }
                if let Ok(n) = server_side.recv(&mut buf) {
                    if drop_s2c(n_s2c) {
                        dr.fetch_add(1, Ordering::Relaxed);
                    } else if let Some(c) = client {
                        let _ = front.send_to(&buf[..n], c);
                    }
                    n_s2c += 1;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        Self {
            addr,
            stop,
            dropped,
            thread: Some(thread),
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn client_config(timer: tlskit::dtls_timer::Config) -> dtls::Config {
    dtls::Config {
        tls: Config12 {
            server_name: Some(NAME.into()),
            cipher_suites: vec![CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256],
            groups: vec![Group12::SECP256R1],
            ..Config12::default()
        },
        timer,
        ..dtls::Config::default()
    }
}

fn client(
    clock: MonotonicClock,
    timer: tlskit::dtls_timer::Config,
    to: SocketAddr,
) -> UdpDriver<DtlsClient<AcceptAll>> {
    client_with(clock, timer, to, AcceptAll)
}

fn client_with<A: Authenticator>(
    clock: MonotonicClock,
    timer: tlskit::dtls_timer::Config,
    to: SocketAddr,
    auth: A,
) -> UdpDriver<DtlsClient<A>> {
    let engine = DtlsClient::new(
        client_config(timer),
        Box::new(random::fail_closed().0),
        auth,
        clock.now_ms(),
    )
    .unwrap();
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.connect(to).unwrap();
    UdpDriver::new(engine, s, clock).unwrap()
}

/// Runs the DTLS server test peer behind a relay: echoes application data, answers `close_notify`.
fn server_behind(
    drop_c2s: fn(usize) -> bool,
    drop_s2c: fn(usize) -> bool,
) -> (Relay, JoinHandle<Result<Vec<u8>, DriveError>>) {
    let server_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_side = UdpSocket::bind("127.0.0.1:0").unwrap();
    server_socket
        .connect(relay_side.local_addr().unwrap())
        .unwrap();
    let relay = Relay::new(
        server_socket.local_addr().unwrap(),
        relay_side,
        drop_c2s,
        drop_s2c,
    );
    let h = std::thread::spawn(move || {
        let mut d =
            UdpDriver::new(support::dtls_server(), server_socket, MonotonicClock::new()).unwrap();
        d.handshake(T)?;
        let mut seen = Vec::new();
        while let Some(data) = d.recv(T)? {
            seen.extend_from_slice(&data);
            d.send(&data)?;
        }
        let _ = d.close();
        Ok(seen)
    });
    (relay, h)
}

#[test]
fn dtls_handshake_and_echo_over_a_clean_path() {
    let (relay, h) = server_behind(|_| false, |_| false);
    let clock = MonotonicClock::new();
    let mut c = client(clock, support::fast_timer(), relay.addr);
    c.handshake(T).unwrap();
    assert!(c.engine().is_established());
    c.send(b"datagram one").unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"datagram one"[..]));
    c.send(b"two").unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"two"[..]));
    c.close().unwrap();
    assert_eq!(c.recv(T).unwrap(), None);
    assert_eq!(h.join().unwrap().unwrap(), b"datagram onetwo");
    assert_eq!(relay.dropped.load(Ordering::Relaxed), 0);
}

#[test]
fn dtls_handshake_survives_dropped_datagrams_by_retransmitting_on_the_deadline() {
    // The first ClientHello and the first two datagrams from the server are lost; the timers must resend them.
    let (relay, h) = server_behind(|n| n == 0, |n| n < 2);
    let clock = MonotonicClock::new();
    let mut c = client(clock, support::fast_timer(), relay.addr);
    let start = Instant::now();
    c.handshake(T).unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(90),
        "a lost first flight needs at least one timer period"
    );
    assert!(relay.dropped.load(Ordering::Relaxed) >= 3);
    c.send(b"after loss").unwrap();
    assert_eq!(c.recv(T).unwrap().as_deref(), Some(&b"after loss"[..]));
    c.close().unwrap();
    assert_eq!(c.recv(T).unwrap(), None);
    assert_eq!(h.join().unwrap().unwrap(), b"after loss");
}

#[test]
fn an_unanswered_handshake_times_out_at_the_callers_deadline() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut c = client(
        MonotonicClock::new(),
        support::fast_timer(),
        silent.local_addr().unwrap(),
    );
    let start = Instant::now();
    assert!(matches!(
        c.handshake(Duration::from_millis(250)),
        Err(DriveError::Timeout)
    ));
    let spent = start.elapsed();
    assert!(
        spent >= Duration::from_millis(240) && spent < Duration::from_millis(1500),
        "{spent:?}"
    );
}

#[test]
fn a_spent_retransmission_budget_is_an_engine_error() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let timer = tlskit::dtls_timer::Config {
        initial_ms: 20,
        max_ms: 40,
        max_retransmits: 2,
        ..support::fast_timer()
    };
    let mut c = client(MonotonicClock::new(), timer, silent.local_addr().unwrap());
    let start = Instant::now();
    assert!(matches!(c.handshake(T), Err(DriveError::Tls(_))));
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "the budget, not the 10 s deadline, ended it"
    );
}

#[test]
fn an_unconnected_socket_is_refused() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let engine = DtlsClient::new(
        client_config(support::fast_timer()),
        Box::new(random::fail_closed().0),
        AcceptAll,
        0,
    )
    .unwrap();
    assert!(UdpDriver::new(engine, s, MonotonicClock::new()).is_err());
}

#[test]
fn a_rejected_server_gets_the_dtls_alert_before_the_error() {
    let (relay, h) = server_behind(|_| false, |_| false);
    let mut c = client_with(
        MonotonicClock::new(),
        support::fast_timer(),
        relay.addr,
        RejectAll(Alert::BadCertificate),
    );
    assert!(matches!(
        c.handshake(T),
        Err(DriveError::Tls(Error::Alert(Alert::BadCertificate)))
    ));
    // The server's driver reports the received alert from the engine's `dtls::Event::Alert`.
    assert!(matches!(
        h.join().unwrap(),
        Err(DriveError::AlertReceived(Alert::BadCertificate))
    ));
}
