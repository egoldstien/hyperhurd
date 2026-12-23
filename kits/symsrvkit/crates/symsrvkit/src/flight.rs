//! Single flight (`docs/architecture.md` section 5): of all the threads that miss one key at once, one fetches and the
//! rest wait for its outcome.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime};

use crate::resolver::FetchError;
use pdbkit::key::{FileName, SymbolKey};

/// How a fetch ended, as every waiter is told it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Outcome {
    Stored,
    NotFound(Option<SystemTime>),
    Failed(FetchError),
}

#[derive(Debug, Default)]
struct Slot {
    outcome: Mutex<Option<Outcome>>,
    ready: Condvar,
}

/// The fetches in flight. Share one between the resolvers that share a cache.
#[derive(Debug, Default)]
pub struct Flights {
    slots: Mutex<HashMap<SymbolKey, Arc<Slot>>>,
}

pub(crate) enum Turn<'a> {
    Lead(Lead<'a>),
    Follow(Waiting),
}

/// The duty to fetch. Dropped without [`Lead::finish`], it fails every waiter.
pub(crate) struct Lead<'a> {
    flights: &'a Flights,
    key: SymbolKey,
    slot: Arc<Slot>,
    outcome: Outcome,
}

pub(crate) struct Waiting(Arc<Slot>);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Flights {
    /// The first caller for a key leads; callers while it leads follow. Names match in any case.
    pub(crate) fn join(&self, key: &SymbolKey) -> Turn<'_> {
        let folded = SymbolKey {
            file: FileName::new(&key.file.folded()).unwrap_or_else(|_| key.file.clone()),
            id: key.id.clone(),
        };
        let mut slots = lock(&self.slots);
        if let Some(slot) = slots.get(&folded) {
            return Turn::Follow(Waiting(Arc::clone(slot)));
        }
        let slot = Arc::new(Slot::default());
        slots.insert(folded.clone(), Arc::clone(&slot));
        Turn::Lead(Lead {
            flights: self,
            key: folded,
            slot,
            outcome: Outcome::Failed(FetchError::Failed),
        })
    }
}

impl Lead<'_> {
    pub(crate) fn finish(mut self, outcome: Outcome) {
        self.outcome = outcome;
    }
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        lock(&self.flights.slots).remove(&self.key);
        *lock(&self.slot.outcome) = Some(self.outcome);
        self.slot.ready.notify_all();
    }
}

impl Waiting {
    /// The leader's outcome, or a failure once `deadline` passes.
    pub(crate) fn wait(&self, deadline: Instant) -> Outcome {
        let mut outcome = lock(&self.0.outcome);
        loop {
            if let Some(done) = *outcome {
                return done;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Outcome::Failed(FetchError::Failed);
            }
            outcome = self
                .0
                .ready
                .wait_timeout(outcome, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}
