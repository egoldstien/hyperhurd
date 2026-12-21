//! A blocking driver for a datagram engine over a [`UdpSocket`].

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use tlskit::tls::Event;

use crate::clock::MonotonicClock;
use crate::engine::DatagramEngine;
use crate::{DriveError, handshake_step, recv_step};

/// Runs a [`DatagramEngine`] over a connected [`UdpSocket`]: sends what the engine queues, calls its
/// `handle_timeout` when `next_deadline` passes (the read timeout is set to the time left), feeds it each datagram,
/// and hands back its events.
///
/// The socket must be connected (`UdpSocket::connect`), so only the peer's datagrams are read. An ICMP error that the
/// system reports on a connected socket (`ConnectionReset`, `ConnectionRefused`) is ignored: UDP is unreliable, and
/// the retransmission budget of the engine, or the caller's timeout, ends a handshake nobody answers.
pub struct UdpDriver<E: DatagramEngine> {
    engine: E,
    socket: UdpSocket,
    clock: MonotonicClock,
    events: VecDeque<Event>,
    buf: Vec<u8>,
}

impl<E: DatagramEngine> UdpDriver<E> {
    /// Wraps a connected socket. `clock` must be the clock the engine's start time was read from.
    ///
    /// # Errors
    ///
    /// The socket is not connected.
    pub fn new(engine: E, socket: UdpSocket, clock: MonotonicClock) -> std::io::Result<Self> {
        socket.peer_addr()?;
        Ok(Self {
            engine,
            socket,
            clock,
            events: VecDeque::new(),
            buf: vec![0; 65_536],
        })
    }

    /// The engine, for queries.
    #[must_use]
    pub fn engine(&self) -> &E {
        &self.engine
    }

    /// The engine, for calls the driver does not wrap. Whatever it queues is sent by the next driver call.
    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }

    /// The socket, for its addresses and options.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Gives the engine back, dropping the socket.
    #[must_use]
    pub fn into_engine(self) -> E {
        self.engine
    }

    fn flush(&mut self) -> std::io::Result<()> {
        while let Some(d) = self.engine.poll_transmit() {
            match self.socket.send(&d) {
                Ok(_) => {}
                Err(e) if ignorable(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn drain(&mut self) {
        while let Some(e) = self.engine.poll_event() {
            self.events.push_back(e);
        }
    }

    fn fail(&mut self, e: tlskit::Error) -> DriveError {
        let _ = self.flush();
        self.drain();
        let received = self.events.iter().find_map(|ev| match ev {
            Event::AlertReceived(a) => Some(*a),
            _ => None,
        });
        received.map_or(DriveError::Tls(e), DriveError::AlertReceived)
    }

    /// Runs until an event is queued, the association is over, or `deadline` passed.
    fn fill(&mut self, deadline: Instant) -> Result<(), DriveError> {
        loop {
            self.flush()?;
            self.drain();
            if !self.events.is_empty() || self.engine.is_closed() {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(DriveError::Timeout);
            }
            let now_ms = self.clock.now_ms();
            let mut wait = left;
            if let Some(due) = self.engine.next_deadline() {
                if due <= now_ms {
                    if let Err(e) = self.engine.handle_timeout(now_ms) {
                        return Err(self.fail(e));
                    }
                    continue;
                }
                wait = wait.min(Duration::from_millis(due - now_ms));
            }
            // A zero read timeout is an error in `std`: wait at least a millisecond.
            self.socket
                .set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
            match self.socket.recv(&mut self.buf) {
                Ok(n) => {
                    let datagram = self.buf[..n].to_vec();
                    if let Err(e) = self.engine.handle_datagram(self.clock.now_ms(), &datagram) {
                        return Err(self.fail(e));
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(e) if ignorable(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// The next event, waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// [`DriveError::Timeout`], [`DriveError::Io`], [`DriveError::Tls`] (also the spent retransmission budget) or
    /// [`DriveError::AlertReceived`]; [`DriveError::Closed`] when the association is over and every event was delivered.
    pub fn next_event(&mut self, timeout: Duration) -> Result<Event, DriveError> {
        self.fill(Instant::now() + timeout)?;
        self.events.pop_front().ok_or(DriveError::Closed)
    }

    /// Runs the handshake to completion within `timeout`.
    ///
    /// # Errors
    ///
    /// Any [`DriveError`].
    pub fn handshake(&mut self, timeout: Duration) -> Result<(), DriveError> {
        let deadline = Instant::now() + timeout;
        loop {
            self.fill(deadline)?;
            let Some(e) = self.events.pop_front() else {
                return Err(DriveError::Closed);
            };
            if let Some(done) = handshake_step(&e) {
                return done;
            }
        }
    }

    /// Queues application data (one record, one datagram) and sends it.
    ///
    /// # Errors
    ///
    /// The engine refuses or the send fails.
    pub fn send(&mut self, data: &[u8]) -> Result<(), DriveError> {
        self.engine.send_application_data(data)?;
        Ok(self.flush()?)
    }

    /// The next application data, or `None` after the peer's `close_notify`, waiting at most `timeout`.
    ///
    /// # Errors
    ///
    /// Any [`DriveError`].
    pub fn recv(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, DriveError> {
        let deadline = Instant::now() + timeout;
        loop {
            self.fill(deadline)?;
            let Some(e) = self.events.pop_front() else {
                return Err(DriveError::Closed);
            };
            if let Some(done) = recv_step(e) {
                return done;
            }
        }
    }

    /// Sends `close_notify` (not retransmitted).
    ///
    /// # Errors
    ///
    /// The engine says the association is over, or the send fails.
    pub fn close(&mut self) -> Result<(), DriveError> {
        self.engine.close()?;
        Ok(self.flush()?)
    }
}

fn ignorable(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused | ErrorKind::Interrupted
    )
}
