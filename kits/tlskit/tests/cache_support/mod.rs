//! The two shared resumption caches of the server engines behind a `Mutex`: the lock the core leaves to the caller
//! (`SharedCache12`, `SharedLedger`). `tlskit-io` has the same two as `LockedCache12` and `LockedLedger`.
#![allow(dead_code, reason = "each test crate uses a different subset")]

/// The TLS 1.2 session id cache behind a `Mutex`, the lock the core leaves to the caller (`SharedCache12`).
struct LockedCache12(std::sync::Mutex<tlskit::tls12_server_resume::CacheState12>);

impl tlskit::tls12_server_resume::SharedCache12 for LockedCache12 {
    fn with(&self, f: &mut dyn FnMut(&mut tlskit::tls12_server_resume::CacheState12)) {
        f(&mut self.0.lock().unwrap());
    }
}

/// An empty session id cache of `capacity` sessions, to hand a clone to each server connection.
pub fn cache12(capacity: usize) -> tlskit::tls12_server_resume::SessionCache12 {
    tlskit::tls12_server_resume::SessionCache12::new(LockedCache12(std::sync::Mutex::new(
        tlskit::tls12_server_resume::CacheState12::new(capacity),
    )))
}

/// The spent-ticket ledger behind a `Mutex` (`SharedLedger`).
struct LockedLedger(std::sync::Mutex<tlskit::tls13_server_resume::LedgerState>);

impl tlskit::tls13_server_resume::SharedLedger for LockedLedger {
    fn with(&self, f: &mut dyn FnMut(&mut tlskit::tls13_server_resume::LedgerState)) {
        f(&mut self.0.lock().unwrap());
    }
}

/// An empty ledger of `capacity` tickets, to hand a clone to each server connection.
pub fn ledger13(capacity: usize) -> tlskit::tls13_server_resume::TicketLedger {
    tlskit::tls13_server_resume::TicketLedger::new(LockedLedger(std::sync::Mutex::new(
        tlskit::tls13_server_resume::LedgerState::new(capacity),
    )))
}
