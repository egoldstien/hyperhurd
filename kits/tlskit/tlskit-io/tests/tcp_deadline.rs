//! `TcpDriver` keeps its caller's deadline when the peer keeps sending and never reads.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tlskit::tls::Event;
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::StreamEngine;
use tlskit_io::tcp::TcpDriver;

/// Queues a lot of output for every input, so that the socket's send buffer fills.
struct Chatty(Vec<u8>);

impl StreamEngine for Chatty {
    fn handle_input(&mut self, _: &[u8], _: u64) -> tlskit::Result<()> {
        self.0.resize(1 << 20, 0);
        Ok(())
    }
    fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
    fn poll_event(&mut self) -> Option<Event> {
        None
    }
    fn send_application_data(&mut self, _: &[u8]) -> tlskit::Result<()> {
        Ok(())
    }
    fn close(&mut self) -> tlskit::Result<()> {
        Ok(())
    }
    fn is_established(&self) -> bool {
        false
    }
}

#[test]
fn a_peer_that_never_reads_does_not_outlast_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut peer = listener.accept().unwrap().0;
    let (stop, stopped) = mpsc::channel::<()>();
    let sender = std::thread::spawn(move || {
        // Never reads; keeps the connection open until the test is done.
        while stopped.recv_timeout(Duration::from_millis(1)).is_err() {
            if peer.write_all(&[0]).is_err() {
                break;
            }
        }
    });
    let mut driver = TcpDriver::new(Chatty(Vec::new()), stream, MonotonicClock::new()).unwrap();
    let started = Instant::now();
    let result = driver.handshake(Duration::from_secs(1));
    let took = started.elapsed();
    assert!(matches!(result, Err(DriveError::Timeout)), "{result:?}");
    // Well under the 30 s a single write was once allowed.
    assert!(took < Duration::from_secs(10), "{took:?}");
    stop.send(()).unwrap();
    sender.join().unwrap();
}
