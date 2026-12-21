//! Overlap flagging across fragments (RFC 5722 4, RFC 8200 4.5): the only state the decoders' callers
//! need, bounded and without a clock. Nothing is reassembled, no payload is kept and nothing is discarded.
//!
//! A fragment is flagged [`Flags::OVERLAPPING_FRAGMENT`] when it shares at least one octet with an earlier
//! fragment of the same datagram, unless it is an exact repeat of one: the same place, the same M flag and the
//! same octets (for an IPv6 first fragment also the same next header). That is flagged
//! [`Flags::DUPLICATE_FRAGMENT`] instead; a packet captured at two points looks like this, and RFC 8200 4.5
//! lets a receiver drop the repeat and keep the datagram. The earlier one has already been reported and is not
//! revisited. The IP headers are not compared. The octets are known again by a digest of them, so a repeat of a
//! fragment that the capture cut short cannot be proven and is flagged as an overlap.
//!
//! A datagram is finished when its fragments cover it without a gap from octet zero to the end its last
//! fragment states, so a later datagram reusing the identification starts afresh. Its digests are kept, so that a
//! repeat arriving after it finished is still flagged, until another fragment comes under the same key or
//! [`MAX_TRACKED_DATAGRAMS`] later ones have finished; such a repeat also starts a datagram afresh. A datagram
//! identical to an earlier one under the same key cannot be told from a repeat. A datagram that never
//! finishes stays until it is the least recently seen of [`MAX_TRACKED_DATAGRAMS`] and another arrives;
//! until then a reused identification (IPv4 has 16 bits) can be flagged against it.
//!
//! What the caps lose is reported: [`Flags::FRAGMENT_STATE_DROPPED`] is set on the fragment that made the
//! tracker forget an unfinished datagram, or whose own octets it could not record. After it, a fragment
//! without [`Flags::OVERLAPPING_FRAGMENT`] may still overlap one that was forgotten. The other two caps only ever
//! lose a [`Flags::DUPLICATE_FRAGMENT`]: a repeat of a fragment past [`MAX_DIGESTS_PER_DATAGRAM`] in an
//! unfinished datagram is flagged as an overlap, and one of a forgotten finished datagram is not flagged.

use std::collections::BTreeMap;

use super::{Flags, FragmentSpan, Network, sha256};
use crate::link::MAX_VLAN_DEPTH;

pub use crate::limits::{MAX_DIGESTS_PER_DATAGRAM, MAX_RANGES_PER_DATAGRAM, MAX_TRACKED_DATAGRAMS};

/// One VLAN tag of the stack a frame was carried on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeTag {
    /// The tag protocol identifier that announced the tag ([`crate::link::ethertype::C_TAG`] or
    /// [`crate::link::ethertype::S_TAG`]); zero where there is no tag.
    pub protocol: u16,
    /// The VLAN identifier.
    pub vid: u16,
}

/// Where a packet was seen. Fragments are only compared within one scope, because a router's two sides
/// captured in one file would otherwise look like repeats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scope {
    /// The capture section.
    pub section: u64,
    /// The capture interface.
    pub interface: u32,
    /// The whole tag stack, outermost first, [`ScopeTag::default`] after the last tag. A service tag and a customer
    /// tag with the same identifier, and the same tags in another order or depth, are different scopes.
    pub vlans: [ScopeTag; MAX_VLAN_DEPTH],
}

/// What identifies a datagram, from [`super::ip4::Packet::fragment_key`] and
/// [`super::ip6::Packet::fragment_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    V4([u8; 4], [u8; 4], u8, u16),
    V6([u8; 16], [u8; 16], u32),
}

/// What is kept of a recorded fragment to know a repeat of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Recorded {
    start: u32,
    len: u32,
    more: bool,
    /// The first half of the SHA-256 of its octets.
    digest: [u8; 16],
}

impl Recorded {
    /// `None` when `data` is not all of the fragment.
    fn new(span: FragmentSpan, more: bool, extra: &[u8], data: [&[u8]; 2]) -> Option<Self> {
        if data[0].len() + data[1].len() != span.len as usize {
            return None;
        }
        let mut digest = [0; 16];
        digest.copy_from_slice(&sha256::digest(&[extra, data[0], data[1]])[..16]);
        Some(Self {
            start: span.start,
            len: span.len,
            more,
            digest,
        })
    }
}

#[derive(Debug, Default)]
struct Datagram {
    /// Its place in `Datagrams::by_age`.
    seen: u64,
    /// `(start, end)` octets, sorted, neither overlapping nor touching.
    ranges: Vec<(u32, u32)>,
    /// Where the last fragment ends, once one has been recorded.
    end: Option<u32>,
    /// The first [`MAX_DIGESTS_PER_DATAGRAM`] fragments recorded.
    fragments: Vec<Recorded>,
}

impl Datagram {
    fn add(&mut self, span: FragmentSpan, last: bool) -> Flags {
        let (start, end) = (span.start, span.start.saturating_add(span.len));
        let from = self.ranges.partition_point(|r| r.1 < start);
        let to = self.ranges.partition_point(|r| r.0 <= end);
        let mut flags = Flags::EMPTY;
        if self.ranges[from..to]
            .iter()
            .any(|r| r.0 < end && start < r.1)
        {
            flags.insert(Flags::OVERLAPPING_FRAGMENT);
        }
        if from < to {
            let joined = (
                start.min(self.ranges[from].0),
                end.max(self.ranges[to - 1].1),
            );
            self.ranges.splice(from..to, [joined]);
        } else if self.ranges.len() < MAX_RANGES_PER_DATAGRAM {
            self.ranges.insert(from, (start, end));
        } else {
            flags.insert(Flags::FRAGMENT_STATE_DROPPED);
            return flags;
        }
        if last {
            self.end.get_or_insert(end);
        }
        flags
    }

    fn is_complete(&self) -> bool {
        matches!((self.ranges.as_slice(), self.end), (&[(0, to)], Some(end)) if to == end)
    }

    fn has(&self, fragment: Option<Recorded>) -> bool {
        fragment.is_some_and(|f| self.fragments.contains(&f))
    }
}

/// Datagrams by key, at most [`MAX_TRACKED_DATAGRAMS`] of them, the least recently seen forgotten first.
#[derive(Debug, Default)]
struct Datagrams {
    by_key: BTreeMap<(Scope, Key), Datagram>,
    /// The same datagrams, least recently seen first.
    by_age: BTreeMap<u64, (Scope, Key)>,
}

impl Datagrams {
    fn get(&self, key: &(Scope, Key)) -> Option<&Datagram> {
        self.by_key.get(key)
    }

    fn take(&mut self, key: &(Scope, Key)) -> Option<Datagram> {
        let datagram = self.by_key.remove(key)?;
        self.by_age.remove(&datagram.seen);
        Some(datagram)
    }

    /// Forgets the least recently seen datagram if there is no room for another, and says whether it did.
    fn make_room(&mut self) -> bool {
        if self.by_key.len() < MAX_TRACKED_DATAGRAMS {
            return false;
        }
        let Some((_, oldest)) = self.by_age.pop_first() else {
            return false;
        };
        self.by_key.remove(&oldest);
        true
    }

    /// Adds a datagram whose key is not held, as the most recently seen. `seen` has to grow with every call.
    fn put(&mut self, key: (Scope, Key), mut datagram: Datagram, seen: u64) {
        datagram.seen = seen;
        self.by_age.insert(seen, key);
        self.by_key.insert(key, datagram);
    }
}

/// Remembers which octets of each unfinished datagram have been seen, and digests of the fragments of unfinished and
/// finished ones. See the [module](self) documentation.
#[derive(Debug, Default)]
pub struct OverlapTracker {
    unfinished: Datagrams,
    /// Digests only.
    finished: Datagrams,
    fragments: u64,
}

impl OverlapTracker {
    /// An empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of unfinished datagrams remembered, at most [`MAX_TRACKED_DATAGRAMS`].
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.unfinished.by_key.len()
    }

    /// Records one decoded packet and returns the flags it earns: [`Flags::OVERLAPPING_FRAGMENT`] or
    /// [`Flags::DUPLICATE_FRAGMENT`], [`Flags::FRAGMENT_STATE_DROPPED`], or none. A packet that is not a
    /// fragment, an IPv6 atomic fragment (RFC 6946 4) and a fragment without data change nothing.
    ///
    /// Call it once per packet, in capture order. The octets are those the headers state, so a capture cut
    /// short by its snapshot length is still compared for overlap in full.
    pub fn observe(&mut self, scope: Scope, network: &Network<'_>) -> Flags {
        let fragment = match network {
            Network::V4(p) => p
                .fragment_key()
                .map(|(src, dst, protocol, id)| Key::V4(src, dst, protocol, id))
                .zip(p.fragment_span())
                .zip(p.fragment)
                .map(|found| (found, (&[][..], [p.payload, &[][..]]))),
            Network::V6(p) => p
                .fragment_key()
                .map(|(src, dst, id)| Key::V6(src, dst, id))
                .zip(p.fragment_span())
                .zip(p.fragment)
                .map(|found| (found, p.fragment_data())),
            Network::V6Header(_) => None,
        };
        match fragment {
            Some((((key, span), fragment), (extra, data))) if span.len != 0 => {
                let record = Recorded::new(span, fragment.more, extra, data);
                self.add((scope, key), span, !fragment.more, record)
            }
            _ => Flags::EMPTY,
        }
    }

    fn add(
        &mut self,
        key: (Scope, Key),
        span: FragmentSpan,
        last: bool,
        record: Option<Recorded>,
    ) -> Flags {
        let mut flags = Flags::EMPTY;
        let after_finished = self.finished.get(&key).is_some_and(|d| d.has(record));
        if !after_finished {
            // Something else under this key: the finished datagram is history.
            self.finished.take(&key);
        }
        let mut datagram = if let Some(known) = self.unfinished.take(&key) {
            known
        } else {
            if self.unfinished.make_room() {
                flags.insert(Flags::FRAGMENT_STATE_DROPPED);
            }
            Datagram::default()
        };
        if datagram.has(record) {
            flags.insert(Flags::DUPLICATE_FRAGMENT);
        } else {
            let mut added = datagram.add(span, last);
            // A repeat of a finished datagram's fragment is recorded again, so that what is new under this key is
            // compared with it. While the finished one is held, only its repeats are, so they overlap each other
            // only where it did, which was flagged then.
            if after_finished {
                added.remove(Flags::OVERLAPPING_FRAGMENT);
                added.insert(Flags::DUPLICATE_FRAGMENT);
            }
            flags.insert(added);
            if !added.contains(Flags::FRAGMENT_STATE_DROPPED)
                && datagram.fragments.len() < MAX_DIGESTS_PER_DATAGRAM
            {
                datagram.fragments.extend(record);
            }
        }
        self.fragments += 1;
        if datagram.is_complete() {
            datagram.ranges = Vec::new();
            self.finished.take(&key);
            self.finished.make_room();
            self.finished.put(key, datagram, self.fragments);
        } else {
            self.unfinished.put(key, datagram, self.fragments);
        }
        flags
    }
}
