//! Packets whose pseudo-header addresses are not those of the IP header: an IPv6 Home Address option
//! (RFC 6275 6.3 and 11.3.1) and an IPv4 source route still being followed (RFC 791 3.1).

mod net_common;

use net_common::{DST4, DST6, SRC4, SRC6, checksum, ext, ip4_with, ip6, seal4, tcp, udp};
use pcapkit::net::{self, Flags};

const HOME: [u8; 16] = [
    0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0x99,
];
const FINAL: [u8; 4] = [198, 51, 100, 7];

fn seal(pseudo: &[u8], mut segment: Vec<u8>, at: usize) -> Vec<u8> {
    let mut all = pseudo.to_vec();
    all.extend_from_slice(&segment);
    let sum = checksum(&all);
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    segment
}

/// `segment` sealed with `source` in the IPv6 pseudo-header.
fn sealed(source: [u8; 16], protocol: u8, segment: Vec<u8>, at: usize) -> Vec<u8> {
    let mut pseudo = [source, DST6].concat();
    pseudo.extend(u32::try_from(segment.len()).unwrap().to_be_bytes());
    pseudo.extend([0, 0, 0, protocol]);
    seal(&pseudo, segment, at)
}

fn home_option(length: u8) -> Vec<u8> {
    let mut option = vec![0xc9, length];
    option.extend(&HOME[..usize::from(length)]);
    option
}

/// A packet with one extension header of `kind` holding `options`, then UDP sealed with `source`.
fn packet(kind: u8, options: &[u8], source: [u8; 16]) -> Vec<u8> {
    let mut payload = ext(17, options);
    payload.extend(sealed(source, 17, udp(b"mobile"), 6));
    ip6(kind, &payload)
}

/// The checksum flags of the verified packet.
fn verdict(bytes: &[u8]) -> (bool, bool) {
    let flags = net::decode_verifying(bytes, None).flags;
    (
        flags.contains(Flags::BAD_CHECKSUM),
        flags.contains(Flags::CHECKSUM_UNVERIFIABLE),
    )
}

const GOOD: (bool, bool) = (false, false);
const BAD: (bool, bool) = (true, false);
const UNKNOWN: (bool, bool) = (false, true);

#[test]
fn a_home_address_replaces_the_source_of_the_pseudo_header() {
    let option = home_option(16);
    assert_eq!(verdict(&packet(60, &option, HOME)), GOOD);
    assert_eq!(verdict(&packet(60, &option, SRC6)), BAD);
    // The option belongs to destination options headers only.
    assert_eq!(verdict(&packet(0, &option, SRC6)), GOOD);

    let mut payload = ext(6, &option);
    payload.extend(sealed(HOME, 6, tcp(&[], b"data"), 16));
    assert_eq!(verdict(&ip6(60, &payload)), GOOD);
}

#[test]
fn a_home_address_that_cannot_be_read_leaves_the_checksum_unverifiable() {
    let short = home_option(15);
    let twice = [home_option(16), home_option(16)].concat();
    // An option that claims more than its header holds.
    let overrun = vec![0xc9, 40, 0, 0];
    for options in [short, twice, overrun] {
        assert_eq!(verdict(&packet(60, &options, HOME)), UNKNOWN, "{options:?}");
    }
}

/// A UDP datagram over IPv4 sealed with `destination`, behind `options`.
fn routed(options: &[u8], destination: [u8; 4]) -> Vec<u8> {
    let segment = udp(b"routed");
    let mut pseudo = [SRC4, destination].concat();
    pseudo.extend([0, 17]);
    pseudo.extend(u16::try_from(segment.len()).unwrap().to_be_bytes());
    ip4_with(17, 0x4000, options, &seal(&pseudo, segment, 6))
}

/// A source route option of one address.
fn route(kind: u8, pointer: u8) -> Vec<u8> {
    let mut option = vec![kind, 7, pointer];
    option.extend(FINAL);
    option
}

#[test]
fn a_source_route_with_addresses_left_makes_a_mismatch_unverifiable() {
    for options in [route(131, 4), route(137, 4), vec![131, 2]] {
        assert_eq!(verdict(&routed(&options, FINAL)), UNKNOWN, "{options:?}");
        assert_eq!(verdict(&routed(&options, DST4)), GOOD, "{options:?}");
    }
}

#[test]
fn a_finished_source_route_and_a_record_route_leave_the_checksum_conclusive() {
    for options in [route(131, 8), route(137, 8), route(7, 4)] {
        assert_eq!(verdict(&routed(&options, FINAL)), BAD, "{options:?}");
        assert_eq!(verdict(&routed(&options, DST4)), GOOD, "{options:?}");
    }
}

#[test]
fn a_bad_header_checksum_stays_bad_under_a_source_route() {
    let mut bytes = ip4_with(17, 0x4000, &route(131, 4), &seal4(17, udp(b"x"), 6));
    bytes[8] = 1;
    assert_eq!(verdict(&bytes), BAD);
}
