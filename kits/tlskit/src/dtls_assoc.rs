//! A caller-side association table for DTLS 1.2 servers (RFC 6347 section 4.2.8, "Establishing New Associations with
//! Existing Parameters").
//!
//! [`crate::dtls_server::Server`] serves one association and never sees a socket. A server that listens on one port
//! keeps one engine per peer address; [`AssociationTable`] is that map, with the rule of section 4.2.8: an epoch-0
//! `ClientHello` from an address that already has an association starts a **second** engine, the old association is
//! **not destroyed**, and it is abandoned when, and only when, the newcomer's `Finished` verifies. The section also
//! allows giving the old one up after the cookie exchange alone; this table waits for the `Finished`. The DTLS 1.3
//! counterpart is [`crate::dtls13_assoc`].
//!
//! * A forged `ClientHello` from a spoofed source address cannot end an association: without a valid cookie the engine
//!   made for it keeps no state, answers with a `HelloVerifyRequest` and is dropped at once (RFC 6347 section 4.2.1).
//! * While two engines share an address, the newcomer is given every datagram. The association in service, once its
//!   handshake is complete, is given only the records of epoch 1 and later: what it can still need from its peer (a
//!   repeated `Finished`, data, alerts) is protected, so an unauthenticated plaintext record, such as a forged alert
//!   or the newcomer's own handshake, never reaches it. An engine drops what does not authenticate under its keys.
//! * A `ClientHello` goes to the engine that is still handshaking (its own retransmission, or its second hello with the
//!   cookie), else, when the association in service has completed its handshake, to a new one. A newcomer that stops
//!   half way holds that place until its retransmission budget is spent ([`AssociationTable::handle_timeout`]).
//!
//! The table keeps no clock and no socket: the caller passes the time and the address key, any `Ord` value of its
//! choosing, with each datagram, and sends what [`AssociationTable::poll_transmit`] yields to the address it names. It
//! reads no Connection ID. Its memory is bounded: at most two engines for each of `max_addresses` addresses, and at
//! most [`UNSENT_LIMIT`] datagrams of engines it no longer holds (more are dropped, as a network may drop them). An
//! established association has no idle timeout: the caller ends it with [`AssociationTable::remove`].
//!
//! The closure that builds an engine must give every engine of one address the same cookie secret and the address as
//! [`Config::client_address`](crate::dtls_server::Config::client_address): the engine that checks a cookie is not the
//! one that made it.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::dtls::Event;
use crate::dtls_frag::Fragment;
use crate::dtls_server::Server;
use crate::error::{Error, Result};
use crate::record::{ContentType, DTLS_HEADER_LEN, split_datagram};
use crate::tls12_msg::handshake_type;

/// How many datagrams of engines that are no longer held (`HelloVerifyRequest`s, the alert of a failed newcomer) wait
/// for [`AssociationTable::poll_transmit`].
pub const UNSENT_LIMIT: usize = 64;

/// What the table did with a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// It went to the engine or engines held for the address.
    Existing,
    /// A `ClientHello` from an address whose association is established started a second engine; the association in
    /// service is kept.
    Challenger,
    /// The newcomer's `Finished` verified with this datagram: the previous association was abandoned and the one now at
    /// the address is new. Its events follow from [`AssociationTable::poll_event`].
    Replaced,
    /// A `ClientHello` was answered, or refused, without keeping anything (the cookie exchange).
    Stateless,
    /// Nothing is at the address and the datagram holds no `ClientHello`, or it holds nothing the association in
    /// service may read.
    Ignored,
}

struct Slot {
    /// The association in service.
    active: Server,
    /// A newcomer that has not completed its handshake.
    pending: Option<Server>,
}

/// A map from peer address to DTLS 1.2 server engine with the rules of RFC 6347 section 4.2.8. See the module
/// documentation.
pub struct AssociationTable<K: Ord + Clone> {
    slots: BTreeMap<K, Slot>,
    max_addresses: usize,
    unsent: VecDeque<(K, Vec<u8>)>,
}

impl<K: Ord + Clone> core::fmt::Debug for AssociationTable<K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AssociationTable({} addresses)", self.slots.len())
    }
}

/// Whether `datagram` carries a plaintext (epoch-0) `ClientHello` fragment.
fn has_client_hello(datagram: &[u8]) -> bool {
    split_datagram(datagram)
        .map_while(core::result::Result::ok)
        .any(|(header, payload)| {
            header.epoch == 0
                && header.content_type == ContentType::Handshake
                && Fragment::parse_all(payload).is_ok_and(|fragments| {
                    fragments
                        .iter()
                        .any(|f| f.msg_type == handshake_type::CLIENT_HELLO)
                })
        })
}

/// The records of `datagram` whose epoch is not 0, in order.
fn protected_records(datagram: &[u8]) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut at = 0;
    for (header, payload) in split_datagram(datagram).map_while(core::result::Result::ok) {
        let end = at + DTLS_HEADER_LEN + payload.len();
        if header.epoch != 0 {
            kept.extend_from_slice(datagram.get(at..end).unwrap_or_default());
        }
        at = end;
    }
    kept
}

/// True for an engine that holds nothing worth keeping: no handshake state and no part of a `ClientHello`.
fn holds_nothing(engine: &Server) -> bool {
    engine.is_closed() || (engine.is_stateless() && !engine.holds_partial_hello())
}

/// Moves what an engine wants to send to the queue of the table.
fn drain<K: Clone>(unsent: &mut VecDeque<(K, Vec<u8>)>, key: &K, engine: &mut Server) {
    while let Some(d) = engine.poll_transmit() {
        if unsent.len() < UNSENT_LIMIT {
            unsent.push_back((key.clone(), d));
        }
    }
}

impl<K: Ord + Clone> AssociationTable<K> {
    /// An empty table that keeps state for at most `max_addresses` addresses.
    #[must_use]
    pub const fn new(max_addresses: usize) -> Self {
        Self {
            slots: BTreeMap::new(),
            max_addresses,
            unsent: VecDeque::new(),
        }
    }

    /// How many addresses the table keeps state for.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True when the table keeps no state.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The association in service at `key`.
    #[must_use]
    pub fn active(&self, key: &K) -> Option<&Server> {
        self.slots.get(key).map(|s| &s.active)
    }

    /// The association in service at `key`, mutably (to send application data or to close it).
    pub fn active_mut(&mut self, key: &K) -> Option<&mut Server> {
        self.slots.get_mut(key).map(|s| &mut s.active)
    }

    /// True when `key` has a newcomer that has not completed its handshake.
    #[must_use]
    pub fn has_pending(&self, key: &K) -> bool {
        self.slots.get(key).is_some_and(|s| s.pending.is_some())
    }

    /// Forgets `key` and returns the association that was in service; a newcomer there is dropped.
    pub fn remove(&mut self, key: &K) -> Option<Server> {
        self.slots.remove(key).map(|s| s.active)
    }

    /// Gives one received datagram from `key` to the engines. `make` builds a server engine for that address and runs
    /// only when a `ClientHello` needs a new one. Call [`AssociationTable::poll_transmit`] and
    /// [`AssociationTable::poll_event`] until both return `None` after every call.
    ///
    /// # Errors
    ///
    /// The error of `make`; the error of an engine that ended its association with this datagram (the other engine of
    /// the address is not affected: [`AssociationTable::active`] tells which one is over); [`Error::Invalid`] when a
    /// new address needs state and the table is full.
    pub fn handle_datagram(
        &mut self,
        key: &K,
        now_ms: u64,
        datagram: &[u8],
        make: impl FnOnce() -> Result<Server>,
    ) -> Result<Delivery> {
        let hello = has_client_hello(datagram);
        let over = self
            .slots
            .get(key)
            .is_some_and(|s| s.active.is_closed() && s.pending.is_none());
        if hello && over {
            // Nothing is in service: there is nothing to protect.
            if let Some(mut s) = self.slots.remove(key) {
                drain(&mut self.unsent, key, &mut s.active);
            }
        }
        let Some(slot) = self.slots.get_mut(key) else {
            return if hello {
                self.first(key, now_ms, datagram, make)
            } else {
                Ok(Delivery::Ignored)
            };
        };

        let mut result = Ok(());
        let mut delivery = Delivery::Existing;
        if hello {
            if let Some(p) = slot.pending.as_mut() {
                result = p.handle_datagram(now_ms, datagram);
            } else if slot.active.finished_verified() {
                // A new handshake beside the association, which stays until the newcomer's Finished verifies
                // (section 4.2.8).
                let mut fresh = make()?;
                result = fresh.handle_datagram(now_ms, datagram);
                delivery = if holds_nothing(&fresh) {
                    Delivery::Stateless
                } else {
                    Delivery::Challenger
                };
                slot.pending = Some(fresh);
            } else {
                result = slot.active.handle_datagram(now_ms, datagram);
            }
        } else {
            if let Some(p) = slot.pending.as_mut() {
                result = p.handle_datagram(now_ms, datagram);
            }
            if slot.pending.as_ref().is_some_and(Server::finished_verified) {
                // The datagram was the newcomer's: the old association is abandoned below.
            } else if slot.active.finished_verified() {
                let records = protected_records(datagram);
                if !records.is_empty() {
                    result = result.and(slot.active.handle_datagram(now_ms, &records));
                } else if slot.pending.is_none() {
                    delivery = Delivery::Ignored;
                }
            } else {
                result = result.and(slot.active.handle_datagram(now_ms, datagram));
            }
        }
        if Self::settle(&mut self.unsent, key, slot) {
            delivery = Delivery::Replaced;
        }
        if slot.pending.is_none()
            && !slot.active.finished_verified()
            && holds_nothing(&slot.active)
            && !slot.active.has_events()
        {
            drain(&mut self.unsent, key, &mut slot.active);
            self.slots.remove(key);
            if hello {
                delivery = Delivery::Stateless;
            }
        }
        result.map(|()| delivery)
    }

    /// The first `ClientHello` of an address: state is kept only if the engine keeps any.
    fn first(
        &mut self,
        key: &K,
        now_ms: u64,
        datagram: &[u8],
        make: impl FnOnce() -> Result<Server>,
    ) -> Result<Delivery> {
        let mut engine = make()?;
        let result = engine.handle_datagram(now_ms, datagram);
        if holds_nothing(&engine) {
            drain(&mut self.unsent, key, &mut engine);
            return result.map(|()| Delivery::Stateless);
        }
        if self.slots.len() >= self.max_addresses {
            self.make_room();
        }
        if self.slots.len() >= self.max_addresses {
            return Err(Error::Invalid("association table is full"));
        }
        self.slots.insert(
            key.clone(),
            Slot {
                active: engine,
                pending: None,
            },
        );
        result.map(|()| Delivery::Existing)
    }

    /// Frees places that nothing depends on: ended associations, else one address that has sent only part of a
    /// `ClientHello`, which anyone can send from any address.
    fn make_room(&mut self) {
        self.collect();
        if self.slots.len() < self.max_addresses {
            return;
        }
        let partial = self
            .slots
            .iter()
            .find(|(_, s)| s.pending.is_none() && s.active.is_stateless())
            .map(|(k, _)| k.clone());
        if let Some(k) = partial {
            self.slots.remove(&k);
        }
    }

    /// Promotes a newcomer whose `Finished` verified (true), and drops one that keeps nothing.
    fn settle(unsent: &mut VecDeque<(K, Vec<u8>)>, key: &K, slot: &mut Slot) -> bool {
        let Some(mut p) = slot.pending.take() else {
            return false;
        };
        if p.finished_verified() {
            // The previous association is abandoned (section 4.2.8), with whatever it had still to send.
            slot.active = p;
            true
        } else {
            if holds_nothing(&p) {
                drain(unsent, key, &mut p);
            } else {
                slot.pending = Some(p);
            }
            false
        }
    }

    /// The next datagram to send and the address key it goes to.
    pub fn poll_transmit(&mut self) -> Option<(K, Vec<u8>)> {
        if let Some(d) = self.unsent.pop_front() {
            return Some(d);
        }
        for (k, s) in &mut self.slots {
            if let Some(d) = s.active.poll_transmit() {
                return Some((k.clone(), d));
            }
            if let Some(d) = s.pending.as_mut().and_then(Server::poll_transmit) {
                return Some((k.clone(), d));
            }
        }
        None
    }

    /// The next event of the associations in service, with the address key.
    pub fn poll_event(&mut self) -> Option<(K, Event)> {
        for (k, s) in &mut self.slots {
            if let Some(e) = s.active.poll_event() {
                return Some((k.clone(), e));
            }
        }
        None
    }

    /// When [`AssociationTable::handle_timeout`] is next due.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.slots
            .values()
            .flat_map(|s| {
                core::iter::once(&s.active)
                    .chain(s.pending.as_ref())
                    .filter_map(Server::next_deadline)
            })
            .min()
    }

    /// Runs the timers of every engine. A handshake whose retransmission budget is spent ends; its error is dropped
    /// (the peer is not answering).
    pub fn handle_timeout(&mut self, now_ms: u64) {
        for (k, s) in &mut self.slots {
            // The only error is the spent budget, which `is_closed` then shows.
            let _ = s.active.handle_timeout(now_ms);
            if let Some(p) = s.pending.as_mut() {
                let _ = p.handle_timeout(now_ms);
            }
            Self::settle(&mut self.unsent, k, s);
        }
    }

    /// Forgets the addresses whose association is over, with no newcomer and no event left to read; what they had still
    /// to send is kept for [`AssociationTable::poll_transmit`].
    pub fn collect(&mut self) {
        let unsent = &mut self.unsent;
        self.slots.retain(|k, s| {
            let over = s.active.is_closed() && s.pending.is_none() && !s.active.has_events();
            if over {
                drain(unsent, k, &mut s.active);
            }
            !over
        });
    }
}
