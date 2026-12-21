//! The lookup order and the provenance of every answer (`docs/architecture.md` section 2). The order is fixed here:
//! negative cache, local indexes, cache, upstreams. A front end supplies the parts and cannot reorder them.
//!
//! Single flight, rate limits and compressed variants are later rows.

use std::fs::File;
use std::io::Read;
use std::time::SystemTime;

use crate::key::SymbolKey;
use crate::store::{Clock, Pin, StoreError};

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
    /// Forgets the negative entry.
    fn clear_negative(&self, key: &SymbolKey);
}

/// What an upstream answered.
pub enum Fetch {
    /// The content, not yet verified.
    Body(Box<dyn Read>),
    /// A definite "not found" (404).
    NotFound,
    /// A server error, a timeout or anything else that says nothing about the key.
    Failed,
}

/// A configured, enabled upstream.
pub trait Upstream {
    /// The configured name.
    fn name(&self) -> &str;
    /// Asks for `key`.
    fn fetch(&self, key: &SymbolKey) -> Fetch;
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
}

/// The only place that knows the lookup order.
pub struct Resolver {
    indexes: Vec<Box<dyn Index>>,
    cache: Box<dyn Cache>,
    upstreams: Vec<Box<dyn Upstream>>,
    clock: Box<dyn Clock>,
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
        }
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
        let mut all_not_found = !self.upstreams.is_empty();
        for upstream in &self.upstreams {
            match upstream.fetch(key) {
                Fetch::Body(mut body) => {
                    if let Ok(found) = self.cache.store(key, &mut body, upstream.name()) {
                        let mut answer = self.answer(Source::Upstream, Some(found));
                        answer.provenance.upstream = Some(upstream.name().to_owned());
                        return answer;
                    }
                    all_not_found = false;
                }
                Fetch::NotFound => {}
                Fetch::Failed => all_not_found = false,
            }
        }
        let mut answer = self.answer(Source::None, None);
        if all_not_found {
            answer.provenance.negative_until = self.cache.record_miss(key);
        }
        answer
    }
}
