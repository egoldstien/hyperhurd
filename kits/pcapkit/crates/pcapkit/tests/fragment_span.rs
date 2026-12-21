//! The span of an IPv6 fragment starts after the fragment header that cut it, whatever atomic fragment
//! headers (RFC 6946) stand before it.

mod net_common;

use net_common::{frag, ip6};
use pcapkit::net::overlap::{OverlapTracker, Scope};
use pcapkit::net::{self, Flags, FragmentSpan, ip6 as v6};

/// An atomic fragment header, then a real one, then sixteen octets of data.
fn packet(offset: u16, more: bool) -> Vec<u8> {
    let mut payload = frag(44, 0, false);
    payload.extend(frag(59, offset, more));
    payload.extend([0xAB; 16]);
    ip6(44, &payload)
}

#[test]
fn an_atomic_header_ahead_is_not_counted_as_fragment_data() {
    for (offset, more) in [(0, true), (2, false)] {
        let bytes = packet(offset, more);
        let span = v6::parse(&bytes).unwrap().fragment_span();
        let start = u32::from(offset) * 8;
        assert_eq!(span, Some(FragmentSpan { start, len: 16 }));
    }
}

#[test]
fn neighbouring_fragments_behind_atomic_headers_do_not_overlap() {
    let mut tracker = OverlapTracker::new();
    for bytes in [packet(0, true), packet(2, false)] {
        let network = net::decode(&bytes, None).network.unwrap();
        let flags = tracker.observe(Scope::default(), &network);
        assert_eq!(flags, Flags::EMPTY);
    }
    assert_eq!(tracker.tracked(), 0);
}
