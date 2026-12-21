//! A session store behind a lock, for the facade's [`tlskit::tls::SharedSessionStore`].
//!
//! The core crate is `no_std` and holds no lock, so a [`tlskit::tls::Client`] that is `Send` reaches its session
//! store through a trait the caller implements. [`LockedStore`] is that implementation over `std::sync::Mutex`: the
//! facade `try_lock`s it inside a call, a busy store is skipped (or fails [`tlskit::tls::Client::new_at`]), and the
//! caller keeps the `Arc` to look inside or to persist what the connections stored.
//!
//! The server side has the same split: [`LockedCache12`] and [`LockedLedger`] put the TLS 1.2 session id cache and the
//! TLS 1.3 spent-ticket ledger behind a `Mutex`, so that the connections of one server can run on different threads
//! and still share one cache and one ledger (`SharedCache12`, `SharedLedger`).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tlskit::resume::SessionStore;
use tlskit::tls::{SessionStoreHandle, SharedSessionStore};
use tlskit::tls12_server_resume::{CacheState12, SessionCache12, SharedCache12};
use tlskit::tls13_server_resume::{LedgerState, SharedLedger, TicketLedger};

/// A [`SessionStore`] behind a `Mutex`, shared by the connections that carry its [`LockedStore::handle`].
pub struct LockedStore<S>(Mutex<S>);

impl<S: SessionStore + Send + 'static> LockedStore<S> {
    /// Wraps `store` in an `Arc` the caller can keep.
    #[must_use]
    pub fn new(store: S) -> Arc<Self> {
        Arc::new(Self(Mutex::new(store)))
    }

    /// The store, locked for the caller. A store whose lock was poisoned by a panic elsewhere is still returned: it
    /// holds only tickets and sessions, and the facade treats a missing one as a full handshake.
    pub fn lock(&self) -> MutexGuard<'_, S> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A handle for [`tlskit::tls::ConfigBuilder::session_store`] to this store; the `Arc` stays with the caller.
    #[must_use]
    pub fn handle(self: &Arc<Self>) -> SessionStoreHandle {
        SessionStoreHandle::shared(self.clone())
    }
}

impl<S: SessionStore + Send + 'static> SharedSessionStore for LockedStore<S> {
    fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool {
        match self.0.try_lock() {
            Ok(mut store) => f(&mut *store),
            Err(std::sync::TryLockError::Poisoned(p)) => f(&mut *p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => return false,
        }
        true
    }
}

/// The TLS 1.2 server's session id cache behind a `Mutex`, shared by the connections that carry its
/// [`LockedCache12::handle`].
pub struct LockedCache12(Mutex<CacheState12>);

impl LockedCache12 {
    /// An empty cache holding up to `capacity` sessions (at least one), in an `Arc` the caller can keep.
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self(Mutex::new(CacheState12::new(capacity))))
    }

    /// The state, locked for the caller. A lock poisoned by a panic elsewhere is still returned: the cache holds
    /// sessions only, and a missing one is a full handshake.
    pub fn lock(&self) -> MutexGuard<'_, CacheState12> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A handle for [`tlskit::tls12_server_resume::Resumption12::cache`] to this cache; the `Arc` stays with the
    /// caller. Give a clone of the handle to every connection.
    #[must_use]
    pub fn handle(self: &Arc<Self>) -> SessionCache12 {
        SessionCache12::shared(self.clone())
    }
}

impl SharedCache12 for LockedCache12 {
    fn with(&self, f: &mut dyn FnMut(&mut CacheState12)) {
        f(&mut self.lock());
    }
}

/// The TLS 1.3 server's spent-ticket ledger behind a `Mutex`, shared by the connections that carry its
/// [`LockedLedger::handle`]: a ticket is accepted once across all of them, whatever thread they run on.
pub struct LockedLedger(Mutex<LedgerState>);

impl LockedLedger {
    /// An empty ledger remembering up to `capacity` tickets (at least one), in an `Arc` the caller can keep.
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self(Mutex::new(LedgerState::new(capacity))))
    }

    /// The state, locked for the caller. A poisoned lock is still returned: the ledger holds ticket identities only.
    pub fn lock(&self) -> MutexGuard<'_, LedgerState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A handle for [`tlskit::tls13_server_resume::Resumption13::ledger`] to this ledger; the `Arc` stays with the
    /// caller. Give a clone of the handle to every connection.
    #[must_use]
    pub fn handle(self: &Arc<Self>) -> TicketLedger {
        TicketLedger::shared(self.clone())
    }
}

impl SharedLedger for LockedLedger {
    fn with(&self, f: &mut dyn FnMut(&mut LedgerState)) {
        f(&mut self.lock());
    }
}
