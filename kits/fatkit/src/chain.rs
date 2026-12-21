//! Cluster-chain classification and walking (`fat.chain.eoc`, `fat.chain.walk`; S14, S34).
//!
//! The specification lists exactly four kinds of entry value (free, end of chain, bad, a next
//! cluster); anything it does not list is [`Link::Invalid`] here, and a chain that reaches a free,
//! bad or invalid entry is corruption, never read through (S34: that policy is this crate's).
//!
//! The walk keeps no record of the clusters it has seen. A loop is found early with Brent's method: one
//! remembered cluster (the mark) is replaced at positions 1, 2, 4, 8, ... and a cluster equal to the mark
//! is a cycle. A chain whose clusters are all distinct never equals the mark, so no valid chain is
//! refused. A chain with `tail` clusters before a loop of `cycle` clusters is refused after at most
//! `2 * max(tail, cycle) + cycle` clusters have been yielded, and never yields the repeated cluster.
//! No chain can legitimately visit more than `cluster_count` distinct clusters, so counting visits
//! and failing when the count would pass `cluster_count` stays as the backstop (pigeonhole).

use crate::fat;
use crate::geometry::{Geometry, Kind};
use crate::{ByteSource, Error};

/// What a FAT entry says about the cluster that follows (S14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// The entry is 0: the cluster is unallocated.
    Free,
    /// The entry is at or above the end-of-chain threshold (`0x0FF8`, `0xFFF8`, `0x0FFFFFF8`); the
    /// cluster holding it is the last cluster of the chain.
    Eoc,
    /// The entry is the bad-cluster value (`0x0FF7`, `0xFFF7`, `0x0FFFFFF7`).
    Bad,
    /// The entry names the next cluster, a valid data cluster of the volume.
    Next(u32),
    /// Anything the specification does not list: the value 1, a value above the volume's highest
    /// cluster that is neither bad nor end of chain, or a reserved value. Carries the raw value.
    Invalid(u32),
}

impl Link {
    /// Classify the raw entry `value` of a volume of `kind` whose highest data cluster is
    /// `max_cluster` (S14).
    #[must_use]
    pub fn classify(kind: Kind, max_cluster: u32, value: u32) -> Self {
        let (eoc, bad) = match kind {
            Kind::Fat12 => (0x0FF8, 0x0FF7),
            Kind::Fat16 => (0xFFF8, 0xFFF7),
            Kind::Fat32 => (0x0FFF_FFF8, 0x0FFF_FFF7),
        };
        if value >= eoc {
            Self::Eoc
        } else if value == bad {
            Self::Bad
        } else if value == 0 {
            Self::Free
        } else if (2..=max_cluster).contains(&value) {
            Self::Next(value)
        } else {
            Self::Invalid(value)
        }
    }
}

/// Read and classify the entry of data cluster `n`.
///
/// # Errors
///
/// [`Error::Invalid`] when `n` is not a data cluster of the volume (0, 1 and anything past
/// [`Geometry::max_cluster`] are refused); otherwise the errors of [`fat::entry`].
pub fn link<S: ByteSource + ?Sized>(
    source: &S,
    geometry: &Geometry,
    n: u32,
) -> Result<Link, Error> {
    if !geometry.is_data_cluster(n) {
        return Err(Error::Invalid("cluster number"));
    }
    let value = fat::entry(source, geometry, n)?;
    Ok(Link::classify(geometry.kind, geometry.max_cluster(), value))
}

/// Where the walk is.
#[derive(Clone, Copy, Debug)]
enum State {
    /// Nothing yielded yet; holds the first cluster from the directory entry.
    Start(u32),
    /// The cluster was yielded; its FAT entry decides what comes next.
    After(u32),
    /// Ended, cleanly or after an error.
    Done,
}

/// A lazy walk down one cluster chain, yielding each data cluster in order.
///
/// A first cluster of 0 is an empty chain (S14). The cluster holding the end-of-chain mark is
/// yielded, then the walk ends. A first cluster outside the data area, a free, bad or invalid entry,
/// or a cluster seen before (a cycle) yields one [`Error::Corrupt`] (or the
/// error of a failed read) and then the walk ends. A cluster's own FAT entry is read only when the walk
/// is asked for the cluster after it.
#[derive(Debug)]
pub struct Chain<'a, S: ?Sized> {
    source: &'a S,
    geometry: Geometry,
    state: State,
    visited: u32,
    /// Brent's mark: a cluster yielded earlier (0 before the first).
    mark: u32,
    /// Visits since the mark was set, and how many make the next mark due.
    since: u32,
    window: u32,
}

impl<'a, S: ByteSource + ?Sized> Chain<'a, S> {
    /// Start a walk at `first`.
    #[must_use]
    pub fn new(source: &'a S, geometry: &Geometry, first: u32) -> Self {
        Self {
            source,
            geometry: *geometry,
            state: State::Start(first),
            visited: 0,
            mark: 0,
            since: 0,
            window: 1,
        }
    }

    /// Count a visit to `cluster` and make it the current one.
    fn visit(&mut self, cluster: u32) -> Result<u32, Error> {
        if self.visited >= self.geometry.cluster_count {
            return Err(Error::Corrupt("cycle"));
        }
        // Brent: equal to the mark means the chain came back to a cluster it already yielded.
        if cluster == self.mark {
            return Err(Error::Corrupt("cycle"));
        }
        self.visited += 1;
        self.since += 1;
        if self.since >= self.window {
            self.mark = cluster;
            self.since = 0;
            self.window = self.window.saturating_mul(2);
        }
        self.state = State::After(cluster);
        Ok(cluster)
    }

    /// The step behind [`Iterator::next`]; an `Err` ends the walk in the caller.
    fn step(&mut self) -> Result<Option<u32>, Error> {
        match self.state {
            State::Done | State::Start(0) => Ok(None),
            State::Start(first) => {
                if !self.geometry.is_data_cluster(first) {
                    return Err(Error::Corrupt("first cluster outside the data area"));
                }
                self.visit(first).map(Some)
            }
            State::After(current) => match link(self.source, &self.geometry, current)? {
                Link::Eoc => Ok(None),
                Link::Next(next) => self.visit(next).map(Some),
                Link::Free => Err(Error::Corrupt("free cluster in a chain")),
                Link::Bad => Err(Error::Corrupt("bad cluster in a chain")),
                Link::Invalid(_) => Err(Error::Corrupt("invalid entry in a chain")),
            },
        }
    }
}

impl<S: ByteSource + ?Sized> Iterator for Chain<'_, S> {
    type Item = Result<u32, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.step() {
            Ok(Some(cluster)) => Some(Ok(cluster)),
            Ok(None) => {
                self.state = State::Done;
                None
            }
            Err(e) => {
                self.state = State::Done;
                Some(Err(e))
            }
        }
    }
}

impl<S: ByteSource + ?Sized> core::iter::FusedIterator for Chain<'_, S> {}

/// The cluster at zero-based position `index` of the chain from `first`, or `None` when the chain
/// ends before it. Reads no FAT entry past the one that leads to `index`.
///
/// # Errors
///
/// Any error the walk meets on the way to `index`.
pub fn cluster_at<S: ByteSource + ?Sized>(
    source: &S,
    geometry: &Geometry,
    first: u32,
    index: u32,
) -> Result<Option<u32>, Error> {
    let mut walk = Chain::new(source, geometry, first);
    for _ in 0..index {
        if walk.next().transpose()?.is_none() {
            return Ok(None);
        }
    }
    walk.next().transpose()
}

/// The number of clusters in the chain from `first` (0 for an empty chain), bounded by the
/// volume's cluster count.
///
/// # Errors
///
/// Any error the walk meets, a cycle included.
pub fn chain_len<S: ByteSource + ?Sized>(
    source: &S,
    geometry: &Geometry,
    first: u32,
) -> Result<u32, Error> {
    let mut len = 0_u32;
    for cluster in Chain::new(source, geometry, first) {
        cluster?;
        len += 1;
    }
    Ok(len)
}

/// Whether the chain from `first` holds at least `min` clusters. Stops as soon as `min` clusters
/// have been seen, so it reads no FAT entry that the answer does not need.
///
/// # Errors
///
/// Any error the walk meets before `min` clusters have been seen.
pub fn chain_at_least<S: ByteSource + ?Sized>(
    source: &S,
    geometry: &Geometry,
    first: u32,
    min: u32,
) -> Result<bool, Error> {
    let mut walk = Chain::new(source, geometry, first);
    for _ in 0..min {
        if walk.next().transpose()?.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}
