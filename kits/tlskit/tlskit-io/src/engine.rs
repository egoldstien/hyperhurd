//! What the drivers need from an engine, implemented for the engine types of `tlskit`.
//!
//! Every engine reports the one event type of the front end, [`tlskit::tls::Event`]; the TLS 1.2 `Closed` and the
//! DTLS `Alert` and `Closed` are mapped to `PeerClosed` and `AlertReceived`.

use tlskit::auth::Authenticator;
use tlskit::tls::Event;
use tlskit::tls13_server::Signer as Signer13;
use tlskit::{dtls, dtls_server, tls, tls12, tls12_server, tls13, tls13_server};

type Result<T> = tlskit::Result<T>;

/// A stream engine: octets in, octets out, no timers (TLS over TCP).
pub trait StreamEngine {
    /// Consumes received octets; `now_ms` is the clock reading (ticket ages).
    ///
    /// # Errors
    ///
    /// As the engine's `handle_input`; a fatal alert due is already in [`StreamEngine::take_output`].
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> Result<()>;
    /// The octets to send, emptied by the call.
    fn take_output(&mut self) -> Vec<u8>;
    /// The next event.
    fn poll_event(&mut self) -> Option<Event>;
    /// Queues application data.
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    fn send_application_data(&mut self, data: &[u8]) -> Result<()>;
    /// Queues `close_notify`.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    fn close(&mut self) -> Result<()>;
    /// The transport ended. Engines that cannot tell (the test-peer servers) do nothing: the driver reports the
    /// truncation itself.
    fn transport_closed(&mut self) {}
    /// True once the handshake is complete and the connection has not ended.
    fn is_established(&self) -> bool;
}

/// A datagram engine with timers (DTLS over UDP).
pub trait DatagramEngine {
    /// Consumes one datagram at `now_ms`.
    ///
    /// # Errors
    ///
    /// As the engine's `handle_datagram`.
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()>;
    /// The clock reached the deadline.
    ///
    /// # Errors
    ///
    /// The retransmission budget is spent.
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()>;
    /// When `handle_timeout` must next be called.
    fn next_deadline(&self) -> Option<u64>;
    /// The next datagram to send.
    fn poll_transmit(&mut self) -> Option<Vec<u8>>;
    /// The next event.
    fn poll_event(&mut self) -> Option<Event>;
    /// Queues application data.
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the association is over.
    fn send_application_data(&mut self, data: &[u8]) -> Result<()>;
    /// Queues `close_notify`.
    ///
    /// # Errors
    ///
    /// When the association is already over.
    fn close(&mut self) -> Result<()>;
    /// True once the handshake is complete and the association has not ended.
    fn is_established(&self) -> bool;
    /// True once the association is over.
    fn is_closed(&self) -> bool;
}

fn from13(e: tls13::Event) -> Event {
    match e {
        tls13::Event::HandshakeComplete => Event::HandshakeComplete,
        tls13::Event::ApplicationData(d) => Event::ApplicationData(d),
        tls13::Event::PeerClosed => Event::PeerClosed,
        tls13::Event::AlertReceived(a) => Event::AlertReceived(a),
        tls13::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
        tls13::Event::TruncatedClose => Event::TruncatedClose,
        tls13::Event::AlertSent(a) => Event::AlertSent(a),
        tls13::Event::CertificateStatus { entry, response } => {
            Event::CertificateStatus { entry, response }
        }
    }
}

fn from12(e: tls12::Event) -> Event {
    match e {
        tls12::Event::HandshakeComplete => Event::HandshakeComplete,
        tls12::Event::ApplicationData(d) => Event::ApplicationData(d),
        tls12::Event::Closed => Event::PeerClosed,
        tls12::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
        tls12::Event::TruncatedClose => Event::TruncatedClose,
        tls12::Event::AlertReceived(a) => Event::AlertReceived(a),
        tls12::Event::AlertSent(a) => Event::AlertSent(a),
        tls12::Event::CertificateStatus { entry, response } => {
            Event::CertificateStatus { entry, response }
        }
    }
}

fn from_dtls(e: dtls::Event) -> Event {
    match e {
        dtls::Event::HandshakeComplete => Event::HandshakeComplete,
        dtls::Event::ApplicationData(d) => Event::ApplicationData(d),
        dtls::Event::Alert(a) => Event::AlertReceived(a),
        dtls::Event::Closed => Event::PeerClosed,
    }
}

impl<A: Authenticator> StreamEngine for tls::Client<A> {
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> Result<()> {
        // Tickets and sessions that arrive in `data` are stamped with the driver's clock (a no-op without resumption).
        tls::Client::set_time(self, now_ms);
        tls::Client::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls::Client::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        tls::Client::poll_event(self)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls::Client::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls::Client::close(self)
    }
    fn transport_closed(&mut self) {
        tls::Client::transport_closed(self);
    }
    fn is_established(&self) -> bool {
        tls::Client::is_established(self)
    }
}

impl<A: Authenticator> StreamEngine for tls13::Client<A> {
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> Result<()> {
        self.handle_input_at(data, now_ms)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls13::Client::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        tls13::Client::poll_event(self).map(from13)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls13::Client::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls13::Client::close(self);
        Ok(())
    }
    fn transport_closed(&mut self) {
        tls13::Client::transport_closed(self);
    }
    fn is_established(&self) -> bool {
        self.is_connected()
    }
}

impl<A: Authenticator> StreamEngine for tls12::Client<A> {
    fn handle_input(&mut self, data: &[u8], _now_ms: u64) -> Result<()> {
        tls12::Client::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls12::Client::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        tls12::Client::poll_event(self).map(from12)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls12::Client::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls12::Client::close(self)
    }
    fn transport_closed(&mut self) {
        tls12::Client::transport_closed(self);
    }
    fn is_established(&self) -> bool {
        tls12::Client::is_established(self) && !tls12::Client::is_closed(self)
    }
}

impl<S: Signer13> StreamEngine for tls13_server::Server<S> {
    fn handle_input(&mut self, data: &[u8], _now_ms: u64) -> Result<()> {
        tls13_server::Server::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls13_server::Server::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        tls13_server::Server::poll_event(self).map(from13)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls13_server::Server::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls13_server::Server::close(self);
        Ok(())
    }
    fn is_established(&self) -> bool {
        self.is_connected()
    }
}

impl StreamEngine for tls12_server::Server {
    fn handle_input(&mut self, data: &[u8], _now_ms: u64) -> Result<()> {
        tls12_server::Server::handle_input(self, data)
    }
    fn take_output(&mut self) -> Vec<u8> {
        tls12_server::Server::take_output(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        tls12_server::Server::poll_event(self).map(from12)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        tls12_server::Server::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        tls12_server::Server::close(self)
    }
    fn is_established(&self) -> bool {
        tls12_server::Server::is_established(self) && !tls12_server::Server::is_closed(self)
    }
}

impl<A: Authenticator> DatagramEngine for dtls::Client<A> {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        dtls::Client::handle_datagram(self, now_ms, datagram)
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        dtls::Client::handle_timeout(self, now_ms)
    }
    fn next_deadline(&self) -> Option<u64> {
        dtls::Client::next_deadline(self)
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        dtls::Client::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        dtls::Client::poll_event(self).map(from_dtls)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        dtls::Client::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        dtls::Client::close(self)
    }
    fn is_established(&self) -> bool {
        dtls::Client::is_established(self)
    }
    fn is_closed(&self) -> bool {
        dtls::Client::is_closed(self)
    }
}

impl DatagramEngine for dtls_server::Server {
    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        dtls_server::Server::handle_datagram(self, now_ms, datagram)
    }
    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        dtls_server::Server::handle_timeout(self, now_ms)
    }
    fn next_deadline(&self) -> Option<u64> {
        dtls_server::Server::next_deadline(self)
    }
    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        dtls_server::Server::poll_transmit(self)
    }
    fn poll_event(&mut self) -> Option<Event> {
        dtls_server::Server::poll_event(self).map(from_dtls)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        dtls_server::Server::send_application_data(self, data)
    }
    fn close(&mut self) -> Result<()> {
        dtls_server::Server::close(self)
    }
    fn is_established(&self) -> bool {
        dtls_server::Server::is_established(self)
    }
    fn is_closed(&self) -> bool {
        dtls_server::Server::is_closed(self)
    }
}
