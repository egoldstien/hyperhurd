//! The hot paths stay linear in the size of the capture: flow iteration, `decode::layers`, the fragment overlap
//! tracker and conversion.
//!
//! Two kinds of check. The ones that always run compare what the public API returns for N and 8N packets
//! (counts, the tracker's state against its caps, the length of a converted file), which no clock is needed for
//! and which would show a path that stops doing its work or lets its state grow with the input. Time cannot be
//! counted without a clock, so the `#[ignore]`d ones compare wall time of N against 8N packets, the best of three
//! runs each: linear work gives a ratio near 8, quadratic work near 64, and the limit is 24. Run them in release
//! mode, on an idle machine:
//!
//!     cargo test --release --test scaling -- --ignored
//!
//! Inputs come from a seeded xorshift generator: no clock, no `RandomState`.

#![allow(
    clippy::cast_precision_loss,
    reason = "counts of a few thousand, compared as ratios"
)]

mod flow_common;
mod net_common;

use std::time::{Duration, Instant};

use flow_common::{BROADCAST, CLIENT, frame, ipv4, tcp, udp};
use net_common::{frag, ip4_with, ip6};
use pcapkit::decode::{self, Captured};
use pcapkit::flow;
use pcapkit::net::overlap::{MAX_TRACKED_DATAGRAMS, OverlapTracker, Scope};
use pcapkit::net::{self, Flags};
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use pcapkit::{LinkType, Timestamp};

const SMALL: usize = 2_000;
const BIG: usize = 8 * SMALL;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn v4_fragment(id: u16, offset: u16, more: bool, len: usize) -> Vec<u8> {
    let word = offset | if more { 0x2000 } else { 0 };
    let mut p = ip4_with(17, word, &[], &vec![0; len]);
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p
}

fn v6_fragment(id: u32, offset: u16, more: bool, len: usize) -> Vec<u8> {
    let mut payload = frag(17, offset, more);
    payload[4..8].copy_from_slice(&id.to_be_bytes());
    payload.resize(8 + len, 0);
    ip6(44, &payload)
}

/// `count` frames of mixed traffic: UDP, TCP, IPv4 and IPv6 fragments with random identifications, VLAN tags and
/// cut-off packets.
fn frames(count: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut rng = Rng(seed);
    (0..count)
        .map(|_| {
            let len = usize::try_from(rng.below(120)).unwrap();
            let body = vec![0xA5; len];
            let (ether, packet) = match rng.below(5) {
                0 => (
                    0x0800,
                    ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &udp(68, 67, &body)),
                ),
                1 => {
                    let sequence = u32::try_from(rng.next() >> 32).unwrap();
                    let segment = tcp(50_000, 80, sequence, 0x10, &body);
                    (0x0800, ipv4(6, [10, 0, 0, 2], [10, 0, 0, 1], &segment))
                }
                2 => {
                    let id = u16::try_from(rng.below(1 << 16)).unwrap();
                    let offset = u16::try_from(rng.below(64)).unwrap();
                    (0x0800, v4_fragment(id, offset, rng.below(2) == 0, len))
                }
                3 => {
                    let id = u32::try_from(rng.below(512)).unwrap();
                    let offset = u16::try_from(rng.below(64)).unwrap();
                    (0x86DD, v6_fragment(id, offset, rng.below(2) == 0, len))
                }
                _ => (0x0800, ipv4(17, [0; 4], [255; 4], &udp(68, 67, &body))),
            };
            let tags: &[(u16, u16)] = if rng.below(4) == 0 {
                &[(0x8100, 7)]
            } else {
                &[]
            };
            let mut data = frame(BROADCAST, CLIENT, tags, ether, &packet);
            if rng.below(8) == 0 {
                data.truncate(data.len() / 2);
            }
            data
        })
        .collect()
}

fn pcap_file(frames: &[Vec<u8>]) -> Vec<u8> {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for (i, data) in frames.iter().enumerate() {
        let time = Timestamp::new(1 + u64::try_from(i).unwrap() / 1000, 0).unwrap();
        let original = u32::try_from(data.len() + 4).unwrap();
        writer.write_record(time, original, data).unwrap();
    }
    writer.into_inner()
}

/// The best of three runs of `work`.
fn best_of_three(mut work: impl FnMut()) -> Duration {
    (0..3)
        .map(|_| {
            let start = Instant::now();
            work();
            start.elapsed()
        })
        .min()
        .unwrap()
}

/// Asserts that `work` over `BIG` inputs takes less than 24 times as long as over `SMALL` (8 times as many).
fn assert_linear(what: &str, mut work: impl FnMut(usize)) {
    work(SMALL); // Warm up.
    let small = best_of_three(|| work(SMALL));
    let big = best_of_three(|| work(BIG));
    let ratio = big.as_secs_f64() / small.as_secs_f64().max(1e-9);
    assert!(
        ratio < 24.0,
        "{what}: 8x the input took {ratio:.1}x the time ({small:?} -> {big:?})"
    );
}

fn iterate(file: &[u8]) -> (u64, u64) {
    let (mut packets, mut octets) = (0, 0);
    for packet in flow::packets_lenient(file).unwrap() {
        let packet = packet.unwrap();
        packets += 1;
        octets += packet.payload.len() as u64;
    }
    (packets, octets)
}

fn layers(frames: &[Vec<u8>]) -> usize {
    frames
        .iter()
        .map(|data| {
            let view = decode::layers(Captured::new(LinkType(1), data));
            usize::from(view.network().is_some())
        })
        .sum()
}

#[test]
fn flow_iteration_yields_one_item_per_packet_and_work_grows_with_the_input() {
    let (small, big) = (frames(SMALL, 1), frames(BIG, 1));
    // The same seed makes the first SMALL frames the same, so what they yield is a prefix of what the big file does.
    assert_eq!(small[..], big[..SMALL]);
    let (n_small, o_small) = iterate(&pcap_file(&small));
    let (n_big, o_big) = iterate(&pcap_file(&big));
    assert_eq!((n_small, n_big), (SMALL as u64, BIG as u64));
    // Payload octets per packet are those of the generator, so the totals stay in proportion.
    let (per_small, per_big) = (o_small as f64 / SMALL as f64, o_big as f64 / BIG as f64);
    assert!(
        (per_small - per_big).abs() < per_small * 0.15,
        "{per_small} {per_big}"
    );
    // pcapng reads the same packets.
    let ng = flow::convert(&pcap_file(&big)).unwrap().bytes;
    assert_eq!(iterate(&ng), (n_big, o_big));
}

#[test]
fn decode_layers_does_the_same_work_per_frame() {
    let (small, big) = (frames(SMALL, 2), frames(BIG, 2));
    let (a, b) = (
        layers(&small) as f64 / SMALL as f64,
        layers(&big) as f64 / BIG as f64,
    );
    assert!((a - b).abs() < 0.1, "{a} {b}");
}

#[test]
fn the_tracker_holds_at_most_its_caps_however_many_datagrams_arrive() {
    for count in [SMALL, BIG] {
        let mut tracker = OverlapTracker::new();
        let mut dropped = 0;
        for id in 0..count {
            // Distinct first fragments that never finish.
            let bytes = v4_fragment(u16::try_from(id % 60_000).unwrap(), 0, true, 8);
            // Keys repeat after 60,000, so make them distinct by address as well through the scope.
            let scope = Scope {
                section: (id / 60_000) as u64,
                ..Scope::default()
            };
            let flags = tracker.observe(scope, &net::decode(&bytes, None).network.unwrap());
            dropped += u64::from(flags.contains(Flags::FRAGMENT_STATE_DROPPED));
            assert!(tracker.tracked() <= MAX_TRACKED_DATAGRAMS);
        }
        assert_eq!(tracker.tracked(), MAX_TRACKED_DATAGRAMS);
        assert_eq!(dropped, (count - MAX_TRACKED_DATAGRAMS) as u64);
    }
}

#[test]
fn finished_datagrams_do_not_accumulate_state() {
    let mut tracker = OverlapTracker::new();
    for id in 0..BIG {
        for (offset, more) in [(0, true), (1, false)] {
            let bytes = v4_fragment(u16::try_from(id % 60_000).unwrap(), offset, more, 8);
            let scope = Scope {
                section: (id / 60_000) as u64,
                ..Scope::default()
            };
            let flags = tracker.observe(scope, &net::decode(&bytes, None).network.unwrap());
            assert_eq!(flags, Flags::EMPTY, "datagram {id}");
        }
        assert_eq!(tracker.tracked(), 0);
    }
}

/// One datagram of `count` fragments that leave a gap after each, in a random order.
fn many_fragments(count: usize) -> (u64, u64) {
    let mut rng = Rng(7);
    let mut tracker = OverlapTracker::new();
    let (mut dropped, mut overlapping) = (0, 0);
    for _ in 0..count {
        // Eight octets of data at every second unit of eight, within the offsets IPv4 allows.
        let offset = u16::try_from(2 * rng.below(4_000)).unwrap();
        let bytes = v4_fragment(1, offset, true, 8);
        let flags = tracker.observe(
            Scope::default(),
            &net::decode(&bytes, None).network.unwrap(),
        );
        dropped += u64::from(flags.contains(Flags::FRAGMENT_STATE_DROPPED));
        overlapping += u64::from(flags.contains(Flags::OVERLAPPING_FRAGMENT));
        assert_eq!(tracker.tracked(), 1);
    }
    (dropped, overlapping)
}

#[test]
fn many_fragments_of_one_datagram_are_held_within_the_caps() {
    let (dropped_small, _) = many_fragments(SMALL);
    let (dropped_big, _) = many_fragments(BIG);
    // Past the cap on runs, every fragment that cannot join one is reported as dropped; none can before.
    assert!(dropped_small > 0 && dropped_small < SMALL as u64);
    assert!(dropped_big > dropped_small);
}

#[test]
fn conversion_output_grows_with_the_input() {
    let (small, big) = (frames(SMALL, 3), frames(BIG, 3));
    let (small, big) = (pcap_file(&small), pcap_file(&big));
    let (a, b) = (flow::convert(&small).unwrap(), flow::convert(&big).unwrap());
    assert_eq!((a.packets, b.packets), (SMALL as u64, BIG as u64));
    let (per_a, per_b) = (
        a.bytes.len() as f64 / SMALL as f64,
        b.bytes.len() as f64 / BIG as f64,
    );
    assert!((per_a - per_b).abs() < per_a * 0.1, "{per_a} {per_b}");
    // And back again.
    let back = flow::convert(&b.bytes).unwrap();
    assert_eq!((back.packets, back.bytes.len()), (BIG as u64, big.len()));
}

#[test]
#[ignore = "wall time; run with `cargo test --release --test scaling -- --ignored`"]
fn time_flow_iteration() {
    let all = frames(BIG, 4);
    assert_linear("flow iteration", |n| {
        std::hint::black_box(iterate(&pcap_file(&all[..n])));
    });
}

#[test]
#[ignore = "wall time; run with `cargo test --release --test scaling -- --ignored`"]
fn time_decode_layers() {
    let all = frames(BIG, 5);
    assert_linear("decode::layers", |n| {
        std::hint::black_box(layers(&all[..n]));
    });
}

#[test]
#[ignore = "wall time; run with `cargo test --release --test scaling -- --ignored`"]
fn time_tracker_with_many_datagrams() {
    assert_linear("tracker, many datagrams", |n| {
        let mut tracker = OverlapTracker::new();
        for id in 0..n {
            let bytes = v4_fragment(u16::try_from(id % 60_000).unwrap(), 0, true, 8);
            let scope = Scope {
                section: (id / 60_000) as u64,
                ..Scope::default()
            };
            std::hint::black_box(
                tracker.observe(scope, &net::decode(&bytes, None).network.unwrap()),
            );
        }
    });
}

#[test]
#[ignore = "wall time; run with `cargo test --release --test scaling -- --ignored`"]
fn time_tracker_with_many_fragments_per_datagram() {
    assert_linear("tracker, many fragments", |n| {
        std::hint::black_box(many_fragments(n));
    });
}

#[test]
#[ignore = "wall time; run with `cargo test --release --test scaling -- --ignored`"]
fn time_conversion() {
    let all = frames(BIG, 6);
    assert_linear("conversion", |n| {
        let ng = flow::convert(&pcap_file(&all[..n])).unwrap();
        std::hint::black_box(flow::convert(&ng.bytes).unwrap());
    });
}
