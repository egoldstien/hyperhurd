//! The lookup order and the provenance of every answer (`docs/architecture.md` section 2). The order is fixed here:
//! negative cache, local indexes, cache, upstreams. A front end supplies the parts and cannot reorder them.
//!
//! One fetch per key is enforced here among the resolvers that share a [`Flights`]; rate limits and deadlines on the
//! wire belong to the [`Upstream`]. A compressed variant (`name.pd_`) is tried only after an upstream says 404 to the
//! plain name, and only when [`Resolver::with_compressed`] was called.

use std::fs::File;
use std::io::{self, Read};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crate::expand::{CompressedLimits, expand, read_cabinet};
use crate::flight::{Flights, Outcome, Turn};
use crate::store::{Clock, Pin, StoreError};
use pdbkit::key::SymbolKey;

/// How long one upstream fetch may take when the front end sets no [`Budget`] of its own.
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(300);

/// What one lookup may spend on upstreams.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Nothing is waited for after this instant.
    pub deadline: Instant,
    /// The most content bytes read from an upstream. The upstream's own cap also applies.
    pub max_bytes: u64,
}

impl Budget {
    /// `timeout` from now and at most `max_bytes`.
    #[must_use]
    pub fn new(timeout: Duration, max_bytes: u64) -> Self {
        let now = Instant::now();
        Self {
            deadline: now.checked_add(timeout).unwrap_or(now),
            max_bytes,
        }
    }
}

/// Why an upstream that might have the file did not deliver it. None of these is negative-cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchError {
    /// A server error, a refused connection or certificate, a time-out, or content cut short.
    Failed,
    /// This crate's own limit: try again after the given time.
    RateLimited(Duration),
    /// The file is larger than the size cap or the remaining budget.
    TooLarge,
    /// The content failed verification and was quarantined.
    Rejected,
}

/// Where an answer came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A local index.
    Local,
    /// The cache.
    Cache,
    /// An upstream, during this request.
    Upstream,
    /// A live negative entry.
    NegativeCache,
    /// Nowhere.
    None,
}

/// A check a returned file passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The MSF 7.00 magic.
    MsfMagic,
    /// The binding key equals the requested id.
    BindingKeyMatch,
    /// Within the size cap.
    SizeCap,
}

/// The open file behind an answer.
#[derive(Debug)]
pub struct Content {
    /// Positioned at the start.
    pub file: File,
    /// Holds off eviction, for a cache entry.
    pub pin: Option<Pin>,
}

/// A file one of the parts holds.
#[derive(Debug)]
pub struct Found {
    /// Path relative to its root, never absolute.
    pub relpath: Option<String>,
    /// Bytes.
    pub size: u64,
    /// Lower-case hex, when recorded.
    pub sha256: Option<String>,
    /// The checks it passed.
    pub checks: Vec<Check>,
    /// When it was fetched, for a cache entry.
    pub fetched_at: Option<SystemTime>,
    /// The upstream it was first fetched from, for a cache entry.
    pub upstream: Option<String>,
    /// The bytes.
    pub content: Option<Content>,
}

/// A local index.
pub trait Index {
    /// The configured name.
    fn name(&self) -> &str;
    /// A file verified against `key` now.
    fn find(&self, key: &SymbolKey) -> Option<Found>;
}

/// The cache with its negative entries.
pub trait Cache {
    /// A stored file.
    fn find(&self, key: &SymbolKey) -> Option<Found>;
    /// Verifies and stores fetched content.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`]; nothing is then visible under `key`.
    fn store(
        &self,
        key: &SymbolKey,
        content: &mut dyn Read,
        upstream: &str,
    ) -> Result<Found, StoreError>;
    /// The expiry of a live negative entry.
    fn negative_until(&self, key: &SymbolKey) -> Option<SystemTime>;
    /// Records a miss by every upstream and returns the expiry.
    fn record_miss(&self, key: &SymbolKey) -> Option<SystemTime>;
    /// Forgets the negative entry, and any refusal.
    fn clear_negative(&self, key: &SymbolKey);
    /// Whether content offered for the key failed verification recently, so that it is not fetched again yet.
    fn refused(&self, key: &SymbolKey) -> bool;
    /// Records that content offered for the key failed verification.
    fn record_rejected(&self, key: &SymbolKey);
}

/// What an upstream answered.
pub enum Fetch {
    /// The content, not yet verified.
    Body(Box<dyn Read>),
    /// A definite "not found" (404).
    NotFound,
    /// Something that says nothing about the key.
    Failed(FetchError),
    /// This upstream is not asked for this kind of file; nothing was sent.
    Skipped,
}

/// A configured, enabled upstream.
pub trait Upstream {
    /// The configured name.
    fn name(&self) -> &str;
    /// Asks for `key` within `budget`. The body, when there is one, keeps to the same budget as it is read.
    fn fetch(&self, key: &SymbolKey, budget: &Budget) -> Fetch;
    /// Asks for the compressed variant of `key` (the file name with its last character replaced by `_`), a cabinet
    /// holding the one file. `key` is the requested key, not the compressed one. The default asks for nothing.
    fn fetch_compressed(&self, _key: &SymbolKey, _budget: &Budget) -> Fetch {
        Fetch::Skipped
    }
    /// Requests sent so far, redirects included.
    fn requests(&self) -> u64 {
        0
    }
}

/// An upstream that threads can share.
pub trait SharedUpstream: Upstream + Send + Sync + core::fmt::Debug {}

impl<T: Upstream + Send + Sync + core::fmt::Debug + ?Sized> SharedUpstream for T {}

impl<T: Upstream + ?Sized> Upstream for Arc<T> {
    fn name(&self) -> &str {
        (**self).name()
    }

    fn fetch(&self, key: &SymbolKey, budget: &Budget) -> Fetch {
        (**self).fetch(key, budget)
    }

    fn fetch_compressed(&self, key: &SymbolKey, budget: &Budget) -> Fetch {
        (**self).fetch_compressed(key, budget)
    }

    fn requests(&self) -> u64 {
        (**self).requests()
    }
}

/// Where an answer came from, what was checked and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    /// Where.
    pub source: Source,
    /// The index name, when the source is local.
    pub index: Option<String>,
    /// The upstream name: the one asked now, or the one a cache entry came from.
    pub upstream: Option<String>,
    /// Whether the file passed verification; `false` when there is no file.
    pub verified: bool,
    /// The checks passed.
    pub checks: Vec<Check>,
    /// When the file was fetched.
    pub fetched_at: Option<SystemTime>,
    /// Until when the key is known to be absent.
    pub negative_until: Option<SystemTime>,
    /// When this answer was given.
    pub resolved_at: SystemTime,
}

/// The answer to one lookup.
#[derive(Debug)]
pub struct Answer {
    /// The file, if found.
    pub found: Option<Found>,
    /// How that is known.
    pub provenance: Provenance,
    /// Why an upstream that was asked did not deliver, when nothing was found.
    pub failure: Option<FetchError>,
}

/// The only place that knows the lookup order.
pub struct Resolver {
    indexes: Vec<Box<dyn Index>>,
    cache: Box<dyn Cache>,
    upstreams: Vec<Box<dyn Upstream>>,
    clock: Box<dyn Clock>,
    flights: Option<Arc<Flights>>,
    budget: Option<Budget>,
    compressed: Option<CompressedLimits>,
}

impl Resolver {
    /// `indexes` and `upstreams` are tried in the order given; pass only enabled upstreams.
    #[must_use]
    pub fn new(
        indexes: Vec<Box<dyn Index>>,
        cache: Box<dyn Cache>,
        upstreams: Vec<Box<dyn Upstream>>,
        clock: Box<dyn Clock>,
    ) -> Self {
        Self {
            indexes,
            cache,
            upstreams,
            clock,
            flights: None,
            budget: None,
            compressed: None,
        }
    }

    /// Asks each upstream for `name.pd_` after it said 404 to a `.pdb` name, expands the cabinet within `limits`,
    /// verifies the result as any other file and stores it under the requested name.
    #[must_use]
    pub fn with_compressed(mut self, limits: CompressedLimits) -> Self {
        self.compressed = Some(limits);
        self
    }

    /// Makes concurrent misses of one key, among resolvers that share `flights`, one upstream fetch.
    #[must_use]
    pub fn with_flights(mut self, flights: Arc<Flights>) -> Self {
        self.flights = Some(flights);
        self
    }

    /// What upstreams may spend. Without it: [`DEFAULT_FETCH_TIMEOUT`] per lookup and no byte limit of its own.
    #[must_use]
    pub fn with_budget(mut self, budget: Budget) -> Self {
        self.budget = Some(budget);
        self
    }

    fn answer(&self, source: Source, found: Option<Found>) -> Answer {
        let file = found.as_ref();
        Answer {
            provenance: Provenance {
                source,
                index: None,
                upstream: file.and_then(|f| f.upstream.clone()),
                verified: file.is_some(),
                checks: file.map_or_else(Vec::new, |f| f.checks.clone()),
                fetched_at: file.and_then(|f| f.fetched_at),
                negative_until: None,
                resolved_at: self.clock.now(),
            },
            found,
            failure: None,
        }
    }

    /// Looks `key` up. `refresh` drops the negative entry first.
    #[must_use]
    pub fn resolve(&self, key: &SymbolKey, refresh: bool) -> Answer {
        if refresh {
            self.cache.clear_negative(key);
        } else if let Some(until) = self.cache.negative_until(key) {
            let mut answer = self.answer(Source::NegativeCache, None);
            answer.provenance.negative_until = Some(until);
            return answer;
        }
        for index in &self.indexes {
            if let Some(found) = index.find(key) {
                let mut answer = self.answer(Source::Local, Some(found));
                answer.provenance.index = Some(index.name().to_owned());
                return answer;
            }
        }
        if let Some(found) = self.cache.find(key) {
            return self.answer(Source::Cache, Some(found));
        }
        if self.upstreams.is_empty() {
            return self.answer(Source::None, None);
        }
        let budget = self
            .budget
            .unwrap_or_else(|| Budget::new(DEFAULT_FETCH_TIMEOUT, u64::MAX));
        let Some(flights) = &self.flights else {
            return self.ask(key, &budget);
        };
        match flights.join(key) {
            Turn::Follow(waiting) => match waiting.wait(budget.deadline) {
                Outcome::Stored => match self.cache.find(key) {
                    Some(found) => self.answer(Source::Upstream, Some(found)),
                    None => self.failed(FetchError::Failed),
                },
                Outcome::NotFound(until) => {
                    let mut answer = self.answer(Source::None, None);
                    answer.provenance.negative_until = until;
                    answer
                }
                Outcome::Failed(why) => self.failed(why),
            },
            Turn::Lead(lead) => {
                // Another flight may have landed between the lookups above and the join.
                let answer = match self.cache.find(key) {
                    Some(found) => self.answer(Source::Cache, Some(found)),
                    None => match self.cache.negative_until(key).filter(|_| !refresh) {
                        Some(until) => {
                            let mut answer = self.answer(Source::NegativeCache, None);
                            answer.provenance.negative_until = Some(until);
                            answer
                        }
                        None => self.ask(key, &budget),
                    },
                };
                lead.finish(match (&answer.found, answer.failure) {
                    (Some(_), _) => Outcome::Stored,
                    (None, Some(why)) => Outcome::Failed(why),
                    (None, None) => Outcome::NotFound(answer.provenance.negative_until),
                });
                answer
            }
        }
    }

    fn failed(&self, why: FetchError) -> Answer {
        let mut answer = self.answer(Source::None, None);
        answer.failure = Some(why);
        answer
    }

    /// Maps what the store said to what the caller is told, quarantining a refusal in the cache's memory.
    fn stored(
        &self,
        key: &SymbolKey,
        result: Result<Found, StoreError>,
    ) -> Result<Found, FetchError> {
        result.map_err(|error| match error {
            StoreError::TooLarge => FetchError::TooLarge,
            StoreError::Io(e) if e.kind() == io::ErrorKind::FileTooLarge => FetchError::TooLarge,
            StoreError::Rejected(_) => {
                self.cache.record_rejected(key);
                FetchError::Rejected
            }
            StoreError::Io(_) | StoreError::Path => FetchError::Failed,
        })
    }

    /// Expands a cabinet body and stores the one file in it under `key`.
    fn store_compressed(
        &self,
        key: &SymbolKey,
        body: &mut dyn Read,
        upstream: &str,
        limits: &CompressedLimits,
    ) -> Result<Found, FetchError> {
        let cabinet = read_cabinet(body, limits)?;
        let bytes = match expand(&cabinet, limits) {
            Ok(bytes) => bytes,
            Err(FetchError::Rejected) => {
                self.cache.record_rejected(key);
                return Err(FetchError::Rejected);
            }
            Err(why) => return Err(why),
        };
        drop(cabinet);
        self.stored(
            key,
            self.cache.store(key, &mut io::Cursor::new(bytes), upstream),
        )
    }

    /// The upstreams in order, writing through the cache. A miss is recorded only when every one of them said 404.
    fn ask(&self, key: &SymbolKey, budget: &Budget) -> Answer {
        if self.cache.refused(key) {
            return self.failed(FetchError::Rejected);
        }
        let mut all_not_found = true;
        let mut failure = None;
        let compressible = key.file.as_str().len() > 4
            && key
                .file
                .as_str()
                .get(key.file.as_str().len() - 4..)
                .is_some_and(|e| e.eq_ignore_ascii_case(".pdb"));
        for upstream in &self.upstreams {
            let mut fetched = upstream.fetch(key, budget);
            if let (Fetch::NotFound, Some(limits), true) =
                (&fetched, &self.compressed, compressible)
            {
                match upstream.fetch_compressed(key, budget) {
                    Fetch::Body(mut body) => {
                        match self.store_compressed(key, &mut body, upstream.name(), limits) {
                            Ok(found) => {
                                let mut answer = self.answer(Source::Upstream, Some(found));
                                answer.provenance.upstream = Some(upstream.name().to_owned());
                                return answer;
                            }
                            Err(why) => {
                                all_not_found = false;
                                failure = Some(why);
                            }
                        }
                        continue;
                    }
                    Fetch::Failed(why) => fetched = Fetch::Failed(why),
                    Fetch::NotFound | Fetch::Skipped => {}
                }
            }
            match fetched {
                Fetch::Body(mut body) => {
                    match self.stored(key, self.cache.store(key, &mut body, upstream.name())) {
                        Ok(found) => {
                            let mut answer = self.answer(Source::Upstream, Some(found));
                            answer.provenance.upstream = Some(upstream.name().to_owned());
                            return answer;
                        }
                        Err(why) => {
                            all_not_found = false;
                            failure = Some(why);
                        }
                    }
                }
                Fetch::NotFound => {}
                Fetch::Failed(why) => {
                    all_not_found = false;
                    failure = Some(why);
                }
                Fetch::Skipped => all_not_found = false,
            }
        }
        let mut answer = self.answer(Source::None, None);
        answer.failure = failure;
        if all_not_found {
            answer.provenance.negative_until = self.cache.record_miss(key);
        }
        answer
    }
}
