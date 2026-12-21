//! Network and transport header decoders.
//!
//! Every decoder takes a byte slice that starts at its own header, borrows from it and allocates
//! nothing. A header that cannot be read at all is an [`Error`]; anything else that is wrong with
//! a packet is a bit in its [`Flags`]. No input makes a decoder panic.

use std::fmt;

pub mod csum;
mod decode;
pub mod ip4;
pub mod ip6;
pub mod overlap;
mod sha256;
pub mod tcp;
pub mod udp;

pub use decode::{IpVersion, Layered, Network, Transport, decode, decode_verifying};

/// IP protocol and next-header numbers, from the IANA "Assigned Internet Protocol Numbers"
/// registry.
pub mod protocol {
    /// IPv6 hop-by-hop options header.
    pub const HOP_BY_HOP: u8 = 0;
    /// Transmission Control Protocol.
    pub const TCP: u8 = 6;
    /// User Datagram Protocol.
    pub const UDP: u8 = 17;
    /// IPv6 routing header.
    pub const IPV6_ROUTE: u8 = 43;
    /// IPv6 fragment header.
    pub const IPV6_FRAGMENT: u8 = 44;
    /// Encapsulating security payload. Reported as the upper-layer protocol.
    pub const ESP: u8 = 50;
    /// Authentication header. Reported as the upper-layer protocol, not walked.
    pub const AH: u8 = 51;
    /// `ICMPv6`.
    pub const ICMPV6: u8 = 58;
    /// IPv6 "no next header".
    pub const NO_NEXT_HEADER: u8 = 59;
    /// IPv6 destination options header.
    pub const DESTINATION_OPTIONS: u8 = 60;
}

/// A set of anomalies and properties seen while decoding.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Flags(u32);

macro_rules! flags {
    ($($(#[$doc:meta])* $name:ident = $bit:expr;)*) => {
        impl Flags {
            $($(#[$doc])* pub const $name: Self = Self(1 << $bit);)*
        }

        const FLAG_NAMES: &[(Flags, &str)] = &[$((Flags::$name, stringify!($name)),)*];
    };
}

flags! {
    /// A length field claims more bytes than were given (a short capture).
    TRUNCATED = 0;
    /// The packet is one fragment of a larger datagram.
    FRAGMENT = 1;
    /// A length field contradicts another length or the bytes of a complete packet.
    BAD_LENGTH = 2;
    /// A checksum was verified and does not match. Expected on packets captured on their sender.
    BAD_CHECKSUM = 3;
    /// A reserved field is not zero.
    RESERVED_BITS = 4;
    /// An option has a length below the minimum, so the option walk stopped.
    OPTION_LENGTH_TOO_SMALL = 5;
    /// An option runs past its options area, so the option walk stopped.
    OPTION_OVERRUN = 6;
    /// A known option has the wrong length for its kind and was kept raw.
    OPTION_BAD_SIZE = 7;
    /// Padding after an end-of-options option is not zero.
    NONZERO_PADDING = 8;
    /// A TCP window-scale shift above [`tcp::MAX_WINDOW_SHIFT`].
    WINDOW_SCALE_TOO_LARGE = 9;
    /// A TCP window-scale option in a segment without SYN, which a receiver ignores.
    WINDOW_SCALE_WITHOUT_SYN = 10;
    /// A fragment that is not the last one does not hold a multiple of eight octets.
    MISALIGNED_FRAGMENT = 11;
    /// The fragment would end beyond the largest possible datagram.
    FRAGMENT_OVERFLOW = 12;
    /// A first fragment too short to hold the fixed transport header.
    TINY_FRAGMENT = 13;
    /// An IPv4 TCP fragment with fragment offset one.
    TCP_FRAGMENT_OFFSET_ONE = 14;
    /// The transport data is from a first fragment, so it may be only part of the datagram.
    INCOMPLETE = 15;
    /// An IPv6 first fragment does not hold the whole header chain through the upper-layer header.
    INCOMPLETE_HEADER_CHAIN = 16;
    /// IPv6 extension headers are out of the recommended order or repeated more than recommended.
    EXT_ORDER = 17;
    /// An unrecognised IPv6 option whose type asks a node to discard the packet.
    UNRECOGNISED_OPTION_ACTION = 18;
    /// A checksum was asked for and could not be checked.
    CHECKSUM_UNVERIFIABLE = 19;
    /// The fragment shares an octet with an earlier one of its datagram and is not an exact repeat of one. Only
    /// [`overlap::OverlapTracker`] sets it.
    OVERLAPPING_FRAGMENT = 20;
    /// The overlap tracker reached a cap, so a missing [`Flags::OVERLAPPING_FRAGMENT`] no longer proves there is
    /// no overlap.
    FRAGMENT_STATE_DROPPED = 21;
    /// The fragment repeats an earlier one of its datagram: same place, same M flag, same octets. Only
    /// [`overlap::OverlapTracker`] sets it.
    DUPLICATE_FRAGMENT = 22;
}

impl Flags {
    /// The empty set.
    pub const EMPTY: Self = Self(0);

    /// Whether every flag of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether no flag is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Adds the flags of `other`.
    pub const fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Removes the flags of `other`.
    pub const fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl std::ops::BitOr for Flags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl fmt::Debug for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut set = f.debug_set();
        for (flag, name) in FLAG_NAMES {
            if self.contains(*flag) {
                set.entry(&format_args!("{name}"));
            }
        }
        set.finish()
    }
}

/// The header an [`Error`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Layer {
    /// The IPv4 header.
    Ip4,
    /// The IPv6 fixed header.
    Ip6,
    /// An IPv6 extension header.
    Ip6Extension,
    /// The UDP header.
    Udp,
    /// The TCP header.
    Tcp,
}

/// Why a header could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes end before the header does.
    Truncated {
        /// The header being read.
        layer: Layer,
        /// Bytes the header needs, counted from its start.
        need: usize,
        /// Bytes available.
        have: usize,
    },
    /// The IP version nibble is not the one expected.
    BadVersion {
        /// The nibble found.
        found: u8,
    },
    /// A header-length field (IHL, data offset) below its minimum.
    BadHeaderLength {
        /// The header being read.
        layer: Layer,
        /// The header length it states, in octets.
        value: usize,
    },
    /// A total or datagram length smaller than the header it covers.
    BadLength {
        /// The header being read.
        layer: Layer,
        /// The length it states, in octets.
        value: usize,
    },
    /// A hop-by-hop options header that does not immediately follow the IPv6 header.
    HopByHopMisplaced,
    /// More IPv6 extension headers than [`ip6::MAX_EXT_HEADERS`].
    ChainTooDeep,
    /// A zero IPv6 payload length before a hop-by-hop header: a jumbogram, which is not decoded.
    UnsupportedJumbogram,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated { layer, need, have } => {
                write!(
                    f,
                    "{layer:?} header truncated: need {need} bytes, have {have}"
                )
            }
            Self::BadVersion { found } => write!(f, "unexpected IP version {found}"),
            Self::BadHeaderLength { layer, value } => {
                write!(f, "{layer:?} header length {value} is invalid")
            }
            Self::BadLength { layer, value } => write!(f, "{layer:?} length {value} is invalid"),
            Self::HopByHopMisplaced => f.write_str("hop-by-hop header is not first"),
            Self::ChainTooDeep => f.write_str("too many IPv6 extension headers"),
            Self::UnsupportedJumbogram => f.write_str("IPv6 jumbograms are not supported"),
        }
    }
}

impl std::error::Error for Error {}

/// Where a fragment sits in its datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// The identification field (16 bits for IPv4, 32 for IPv6).
    pub id: u32,
    /// Offset of this fragment's data, in units of eight octets.
    pub offset: u16,
    /// Whether more fragments follow.
    pub more: bool,
}

impl Fragment {
    /// Offset of this fragment's data in octets.
    #[must_use]
    pub fn byte_offset(self) -> u32 {
        u32::from(self.offset) * 8
    }

    /// Whether the fragment is the whole datagram: offset zero and no more fragments.
    #[must_use]
    pub const fn is_atomic(self) -> bool {
        self.offset == 0 && !self.more
    }
}

/// The octets of the original datagram that one fragment carries.
///
/// The decoders keep no state, so they cannot see that two packets overlap;
/// [`overlap::OverlapTracker`] does, or a caller compares two spans with [`FragmentSpan::overlaps`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentSpan {
    /// First octet.
    pub start: u32,
    /// Number of octets.
    pub len: u32,
}

impl FragmentSpan {
    /// Whether the two spans share at least one octet.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.len != 0
            && other.len != 0
            && self.start < other.start.saturating_add(other.len)
            && other.start < self.start.saturating_add(self.len)
    }
}

/// Reads a big-endian `u16` at `at`. The caller has checked the length.
pub(crate) fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

/// Reads a big-endian `u32` at `at`. The caller has checked the length.
pub(crate) fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Copies `N` octets at `at`. The caller has checked the length.
pub(crate) fn array<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

/// One step of the option walk shared by IPv4 and TCP: kinds 0 and 1 are one octet, every other
/// kind is followed by a length that counts the kind and length octets (RFC 791 3.1, RFC 9293 3.1).
///
/// Returns the next option as `(kind, data)`, skipping no-operations, and advances `rest`. `None`
/// ends the walk, with any anomaly added to `flags`. Each `Some` consumes at least two octets.
pub(crate) fn next_option<'a>(rest: &mut &'a [u8], flags: &mut Flags) -> Option<(u8, &'a [u8])> {
    loop {
        let area: &'a [u8] = rest;
        let (&kind, tail) = area.split_first()?;
        match kind {
            0 => {
                if tail.iter().any(|&b| b != 0) {
                    flags.insert(Flags::NONZERO_PADDING);
                }
                *rest = &[];
                return None;
            }
            1 => *rest = tail,
            _ => {
                *rest = &[];
                let Some(&len) = tail.first() else {
                    flags.insert(Flags::OPTION_OVERRUN);
                    return None;
                };
                let len = usize::from(len);
                if len < 2 {
                    flags.insert(Flags::OPTION_LENGTH_TOO_SMALL);
                    return None;
                }
                if len > area.len() {
                    flags.insert(Flags::OPTION_OVERRUN);
                    return None;
                }
                *rest = &area[len..];
                return Some((kind, &area[2..len]));
            }
        }
    }
}
