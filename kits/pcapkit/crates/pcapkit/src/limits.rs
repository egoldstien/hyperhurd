//! Every cap this crate puts on what a file or a packet may claim, in one place.
//!
//! A capture is a file from elsewhere, so nothing in it may decide how much memory or time is spent. No text read for
//! this crate sets these bounds: each is a decision of this crate. The value of each constant is the default, and a
//! value equal to it is accepted while the next one above is rejected (the overlap tracker evicts and says so).
//!
//! | Cap | Default | Change it with | Above it |
//! |---|---|---|---|
//! | [`MAX_RECORD_LEN`] | 16 MiB | [`pcap::Options::max_record_len`](crate::pcap::Options::max_record_len) (reading only) | `RecordTooLong` |
//! | [`MAX_BLOCK_LEN`] | 16 MiB + 64 KiB | [`pcapng::Limits::max_block_len`](crate::pcapng::Limits::max_block_len) | `BlockTooLong` |
//! | [`MAX_OPTIONS`] | 4,096 | [`pcapng::Limits::max_options`](crate::pcapng::Limits::max_options) | `TooManyOptions` |
//! | [`MAX_INTERFACES`] | 4,096 | [`pcapng::Limits::max_interfaces`](crate::pcapng::Limits::max_interfaces) | `TooManyInterfaces` |
//! | [`MAX_SECTIONS`] | 65,536 | [`pcapng::Limits::max_sections`](crate::pcapng::Limits::max_sections) | `TooManySections` |
//! | [`MAX_BLOCKS`] | 100,000,000 | [`pcapng::Limits::max_blocks`](crate::pcapng::Limits::max_blocks) | `TooManyBlocks` |
//! | [`MAX_VLAN_DEPTH`] | 4 | fixed | [`link::Error::TooManyVlanTags`](crate::link::Error::TooManyVlanTags) |
//! | [`MAX_EXT_HEADERS`] | 16 | fixed | [`net::Error::ChainTooDeep`](crate::net::Error::ChainTooDeep) |
//! | [`MAX_TRACKED_DATAGRAMS`] | 1,024 | fixed | the oldest is forgotten, flagged |
//! | [`MAX_RANGES_PER_DATAGRAM`] | 32 | fixed | the octets are not recorded, flagged |
//! | [`MAX_DIGESTS_PER_DATAGRAM`] | 64 | fixed | a repeat of that fragment is flagged as an overlap |
//!
//! Each constant is also reachable where it is used (`pcap`, `pcapng`, `link`, `net::ip6`, `net::overlap`).
//! Maxima that a protocol itself states, such as the largest IPv4 datagram, are not decisions of this crate and stay
//! with their protocol in [`net`](crate::net).

/// The default cap on the captured length of one pcap record: 16 MiB.
///
/// The draft sets no limit below what its 32-bit field can express. The cap stops a length claimed by a file from
/// making [`pcap::StreamReader`](crate::pcap::StreamReader) buffer without bound. A reader can be given another
/// value in [`pcap::Options::max_record_len`](crate::pcap::Options::max_record_len);
/// [`pcap::Writer`](crate::pcap::Writer) refuses records above this one.
pub const MAX_RECORD_LEN: u32 = 16 * 1024 * 1024;

/// The default cap on a pcapng block's total length: far below the 4 GiB a length field can claim, and 64 KiB above
/// [`MAX_RECORD_LEN`], so that a pcap record at its cap still fits an Enhanced Packet Block (32 octets of framing)
/// with room for options and can be converted.
pub const MAX_BLOCK_LEN: u32 = MAX_RECORD_LEN + 64 * 1024;

/// The default cap on the options in one pcapng block, not counting `opt_endofopt`. An empty option takes four
/// octets, so a block at [`MAX_BLOCK_LEN`] could otherwise hold about four million; no writer needs thousands.
pub const MAX_OPTIONS: usize = 4096;

/// The default cap on the interfaces of one pcapng section. It bounds the only table the reader keeps.
pub const MAX_INTERFACES: usize = 4096;

/// The default cap on the sections of one pcapng file, so that a stream of nothing but section headers ends early.
pub const MAX_SECTIONS: u64 = 65_536;

/// The default cap on the blocks of one pcapng file, section headers included. It bounds the time spent on a source
/// that never ends, which a [`pcapng::Feeder`](crate::pcapng::Feeder) can be given; it is far above the packets of a
/// lab capture.
pub const MAX_BLOCKS: u64 = 100_000_000;

/// The most VLAN tags a frame may carry. The sources show at most two; the tags are kept in a fixed array.
pub const MAX_VLAN_DEPTH: usize = 4;

/// The most IPv6 extension headers walked. No cited text bounds the chain (RFC 8200 4.1 asks a node to accept any
/// number), and each header costs at least eight octets of walking; the recommended order of RFC 8200 4.1 uses far
/// fewer.
pub const MAX_EXT_HEADERS: usize = 16;

/// The most unfinished datagrams the [`OverlapTracker`](crate::net::overlap::OverlapTracker) remembers at once. The
/// key is chosen by the sender, so without a cap a capture of first fragments grows the state with its length; this
/// many is far above what a lab link has in flight.
pub const MAX_TRACKED_DATAGRAMS: usize = 1024;

/// The most separate runs of octets the tracker remembers for one datagram. Touching runs are joined, so fragments in
/// order or in reverse order need one; a sender leaving a gap after every fragment could otherwise make about four
/// thousand. With [`MAX_TRACKED_DATAGRAMS`] this bounds the runs to 256 KiB.
pub const MAX_RANGES_PER_DATAGRAM: usize = 32;

/// The most fragments of one datagram the tracker can know again as exact repeats. A datagram of 65,535 octets cut
/// for the IPv6 minimum MTU of 1,280 takes 54. The tracker keeps them for [`MAX_TRACKED_DATAGRAMS`] unfinished and
/// as many finished datagrams, under 4 MiB together.
pub const MAX_DIGESTS_PER_DATAGRAM: usize = 64;

#[cfg(test)]
mod tests {
    #[test]
    fn a_pcap_record_at_its_cap_fits_a_pcapng_block() {
        const { assert!(super::MAX_BLOCK_LEN >= super::MAX_RECORD_LEN + 32) };
    }
}
