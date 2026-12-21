//! Overlapping fragments and their tracker (`ip4.fragment`, `ip6.fragment`, `hostile.fragment`; RFC 5722 4, RFC 6946 4,
//! RFC 8200 4.5) and TCP options cut off a first fragment (RFC 7112 5).

mod flow_common;
mod net_common;

use flow_common::{CLIENT, SERVER, frame};
use net_common::{frag, ip4_with, ip6, tcp};
use pcapkit::Timestamp;
use pcapkit::flow::{self, Packet};
use pcapkit::net::overlap::{
    MAX_RANGES_PER_DATAGRAM, MAX_TRACKED_DATAGRAMS, OverlapTracker, Scope, ScopeTag,
};
use pcapkit::net::{self, Flags};
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use pcapkit::pcapng::{self, Endian, PacketRecord};

const OVERLAP: Flags = Flags::OVERLAPPING_FRAGMENT;
const DROPPED: Flags = Flags::FRAGMENT_STATE_DROPPED;
const DUPLICATE: Flags = Flags::DUPLICATE_FRAGMENT;

/// An IPv4 UDP fragment: `offset` in units of eight octets, `len` octets of data, identification `id`.
fn v4(id: u16, offset: u16, more: bool, len: usize) -> Vec<u8> {
    let word = offset | if more { 0x2000 } else { 0 };
    let mut p = ip4_with(17, word, &[], &vec![0; len]);
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p
}

/// An IPv6 fragment with identification `0xdead_beef`.
fn v6(offset: u16, more: bool, len: usize) -> Vec<u8> {
    let mut payload = frag(17, offset, more);
    payload.resize(8 + len, 0);
    ip6(44, &payload)
}

fn observe_in(tracker: &mut OverlapTracker, scope: Scope, bytes: &[u8]) -> Flags {
    tracker.observe(scope, &net::decode(bytes, None).network.unwrap())
}

fn observe(tracker: &mut OverlapTracker, bytes: &[u8]) -> Flags {
    observe_in(tracker, Scope::default(), bytes)
}

fn tag(protocol: u16, vid: u16) -> ScopeTag {
    ScopeTag { protocol, vid }
}

/// The flags each packet of a sequence earns from one tracker.
fn run(packets: &[Vec<u8>]) -> Vec<Flags> {
    let mut tracker = OverlapTracker::new();
    packets.iter().map(|p| observe(&mut tracker, p)).collect()
}

#[test]
fn an_overlapping_fragment_is_flagged_in_both_families() {
    for make in [|o, m, l| v4(7, o, m, l), v6] {
        // Octets 0..16, then 8..24.
        assert_eq!(
            run(&[make(0, true, 16), make(1, true, 16)]),
            [Flags::EMPTY, OVERLAP]
        );
        // The later fragment may sit below, inside or around the earlier one.
        assert_eq!(run(&[make(2, true, 16), make(1, true, 16)])[1], OVERLAP);
        assert_eq!(run(&[make(0, true, 32), make(1, true, 8)])[1], OVERLAP);
        assert_eq!(run(&[make(1, true, 8), make(0, true, 32)])[1], OVERLAP);
        // An exact repeat is told apart.
        assert_eq!(run(&[make(1, true, 8), make(1, true, 8)])[1], DUPLICATE);
    }
}

#[test]
fn touching_fragments_are_joined_and_not_flagged() {
    // In order, in reverse, and a hole filled last.
    for order in [[0, 1, 2], [2, 1, 0], [0, 2, 1]] {
        let packets = order.map(|o| v4(7, o, true, 8));
        assert_eq!(run(&packets), [Flags::EMPTY; 3], "{order:?}");
    }
    // What was joined is still compared: 0..24 as one run.
    let flags = run(&[
        v4(7, 0, true, 8),
        v4(7, 2, true, 8),
        v4(7, 1, true, 8),
        changed(v4(7, 2, true, 8)),
    ]);
    assert_eq!(flags[3], OVERLAP);
}

#[test]
fn a_fragment_reaching_across_several_runs_joins_them() {
    let mut tracker = OverlapTracker::new();
    for offset in [0, 2, 4] {
        assert_eq!(observe(&mut tracker, &v4(7, offset, true, 8)), Flags::EMPTY);
    }
    // 8..16 and 24..32 are the holes; 8..32 covers both and the run between.
    assert_eq!(observe(&mut tracker, &v4(7, 1, true, 24)), OVERLAP);
    assert_eq!(observe(&mut tracker, &v4(7, 3, true, 8)), OVERLAP);
    assert_eq!(observe(&mut tracker, &v4(7, 5, false, 8)), Flags::EMPTY);
    assert_eq!(tracker.tracked(), 0);
}

#[test]
fn only_the_same_datagram_and_scope_are_compared() {
    let mut tracker = OverlapTracker::new();
    let first = v4(7, 0, true, 16);
    assert_eq!(observe(&mut tracker, &first), Flags::EMPTY);
    // Another identification, another protocol, another source.
    assert_eq!(observe(&mut tracker, &v4(8, 0, true, 16)), Flags::EMPTY);
    for at in [9, 15] {
        let mut other = first.clone();
        other[at] ^= 1;
        assert_eq!(observe(&mut tracker, &other), Flags::EMPTY, "octet {at}");
    }
    for scope in [
        Scope {
            section: 1,
            ..Scope::default()
        },
        Scope {
            interface: 1,
            ..Scope::default()
        },
        Scope {
            vlans: [
                tag(0x8100, 5),
                ScopeTag::default(),
                ScopeTag::default(),
                ScopeTag::default(),
            ],
            ..Scope::default()
        },
    ] {
        assert_eq!(observe_in(&mut tracker, scope, &first), Flags::EMPTY);
    }
    assert_eq!(observe(&mut tracker, &first), DUPLICATE);
    assert_eq!(observe(&mut tracker, &changed(first)), OVERLAP);
}

#[test]
fn a_complete_datagram_is_forgotten_and_the_identification_can_be_reused() {
    let mut tracker = OverlapTracker::new();
    let datagram = [v4(7, 1, false, 8), v4(7, 0, true, 8)];
    for packet in &datagram {
        assert_eq!(observe(&mut tracker, packet), Flags::EMPTY);
    }
    assert_eq!(tracker.tracked(), 0);
    // Other octets under the same identification are a new datagram.
    for packet in datagram.clone().map(changed) {
        assert_eq!(observe(&mut tracker, &packet), Flags::EMPTY);
    }
    assert_eq!(tracker.tracked(), 0);
    // Octets past the end the last fragment states keep the datagram, apart from it or touching it.
    for past in [4, 2] {
        let mut tracker = OverlapTracker::new();
        for packet in [v4(7, past, true, 8), v4(7, 1, false, 8), v4(7, 0, true, 8)] {
            assert_eq!(observe(&mut tracker, &packet), Flags::EMPTY);
        }
        assert_eq!(tracker.tracked(), 1, "{past}");
    }
}

#[test]
fn an_atomic_fragment_neither_overlaps_nor_disturbs_a_queued_datagram() {
    // RFC 6946 4: same addresses and identification, processed in isolation.
    let mut tracker = OverlapTracker::new();
    assert_eq!(observe(&mut tracker, &v6(0, true, 16)), Flags::EMPTY);
    assert_eq!(observe(&mut tracker, &v6(0, false, 16)), Flags::EMPTY);
    assert_eq!(tracker.tracked(), 1);
    assert_eq!(observe(&mut tracker, &v6(1, true, 16)), OVERLAP);
    // Nor do packets that are no fragments.
    let whole = ip4_with(17, 0x4000, &[], &[0; 16]);
    assert_eq!(observe(&mut tracker, &whole), Flags::EMPTY);
    assert_eq!(tracker.tracked(), 1);
}

#[test]
fn a_fragment_without_data_changes_nothing() {
    let mut tracker = OverlapTracker::new();
    assert_eq!(observe(&mut tracker, &v4(7, 1, true, 0)), Flags::EMPTY);
    assert_eq!(tracker.tracked(), 0);
}

#[test]
fn the_datagram_cap_evicts_the_least_recently_seen_and_says_so() {
    let mut tracker = OverlapTracker::new();
    let cap = u16::try_from(MAX_TRACKED_DATAGRAMS).unwrap();
    for id in 0..cap {
        assert_eq!(observe(&mut tracker, &v4(id, 0, true, 8)), Flags::EMPTY);
    }
    // Seeing datagram 0 again makes datagram 1 the oldest.
    assert_eq!(observe(&mut tracker, &v4(0, 2, true, 8)), Flags::EMPTY);
    assert_eq!(observe(&mut tracker, &v4(cap, 0, true, 8)), DROPPED);
    assert_eq!(tracker.tracked(), MAX_TRACKED_DATAGRAMS);
    assert_eq!(observe(&mut tracker, &v4(0, 0, true, 8)), DUPLICATE);
    // Datagram 1 was forgotten: its repeat is not seen as one, and taking it back evicts another.
    assert_eq!(observe(&mut tracker, &v4(1, 0, true, 8)), DROPPED);
    // A flood does not grow the state.
    for id in cap..cap * 4 {
        observe(&mut tracker, &v4(id, 3, true, 8));
    }
    assert_eq!(tracker.tracked(), MAX_TRACKED_DATAGRAMS);
}

#[test]
fn the_range_cap_leaves_the_new_octets_unrecorded_and_says_so() {
    let mut tracker = OverlapTracker::new();
    let cap = u16::try_from(MAX_RANGES_PER_DATAGRAM).unwrap();
    for i in 0..cap {
        assert_eq!(observe(&mut tracker, &v4(7, i * 2, true, 8)), Flags::EMPTY);
    }
    let beyond = v4(7, cap * 2, true, 8);
    assert_eq!(observe(&mut tracker, &beyond), DROPPED);
    assert_eq!(observe(&mut tracker, &beyond), DROPPED, "not recorded");
    // What was recorded is still compared, and a fragment touching a run still joins it.
    assert_eq!(observe(&mut tracker, &changed(v4(7, 0, true, 8))), OVERLAP);
    assert_eq!(observe(&mut tracker, &v4(7, 1, true, 8)), Flags::EMPTY);
    // Joining made room for one run again.
    assert_eq!(observe(&mut tracker, &beyond), Flags::EMPTY);
    assert_eq!(observe(&mut tracker, &beyond), DUPLICATE);
}

/// The same packet with its last octet changed.
fn changed(mut packet: Vec<u8>) -> Vec<u8> {
    *packet.last_mut().unwrap() ^= 1;
    packet
}

#[test]
fn an_exact_repeat_is_a_duplicate_and_other_bytes_are_an_overlap() {
    for make in [|o, m, l| v4(7, o, m, l), |o, m, l| v6(o, m, l)] {
        // As often as it is seen.
        let first = make(1, true, 16);
        assert_eq!(
            run(&[first.clone(), first.clone(), first.clone()]),
            [Flags::EMPTY, DUPLICATE, DUPLICATE]
        );
        assert_eq!(run(&[first.clone(), changed(first.clone())])[1], OVERLAP);
        // The same octets in the same place, now said to be the last ones.
        assert_eq!(run(&[first.clone(), make(1, false, 16)])[1], OVERLAP);
        // The same start and another length.
        assert_eq!(run(&[first, make(1, true, 8)])[1], OVERLAP);
    }
    // The IP header may differ between two captures of one packet.
    let mut hop = v4(7, 0, true, 16);
    hop[8] -= 1;
    assert_eq!(run(&[v4(7, 0, true, 16), hop])[1], DUPLICATE);
}

#[test]
fn a_first_fragment_is_compared_from_the_end_of_its_fragment_header() {
    // A destination options header inside the fragmentable part, then eight octets of UDP.
    let packet = |pad| {
        let mut payload = frag(60, 0, true);
        payload.extend([17, 0, 1, 4, pad, 0, 0, 0]);
        payload.extend([0; 8]);
        ip6(44, &payload)
    };
    let flags = run(&[packet(0), packet(0), packet(1)]);
    assert_eq!(flags, [Flags::EMPTY, DUPLICATE, OVERLAP]);
    // The next header of a first fragment is used in reassembly (RFC 8200 4.5).
    let plain = |next_header| {
        let mut payload = frag(next_header, 0, true);
        payload.extend([0; 16]);
        ip6(44, &payload)
    };
    assert_eq!(run(&[plain(17), plain(58)])[1], OVERLAP);
}

#[test]
fn a_repeat_after_its_datagram_completed_is_still_a_duplicate() {
    let [a, b] = [v4(7, 0, true, 8), v4(7, 1, false, 8)];
    // Every packet seen twice, side by side or one datagram after the other.
    assert_eq!(
        run(&[a.clone(), a.clone(), b.clone(), b.clone()]),
        [Flags::EMPTY, DUPLICATE, Flags::EMPTY, DUPLICATE]
    );
    assert_eq!(
        run(&[a.clone(), b.clone(), a.clone(), b.clone()]),
        [Flags::EMPTY, Flags::EMPTY, DUPLICATE, DUPLICATE]
    );
    // The repeat is remembered as a fragment too: what overlaps it is flagged.
    assert_eq!(
        run(&[a.clone(), b.clone(), a.clone(), changed(a.clone())])[3],
        OVERLAP
    );
    // Another datagram under the same identification ends the memory of the first.
    let other = changed(a.clone());
    assert_eq!(
        run(&[a.clone(), b.clone(), other, b.clone()]),
        [Flags::EMPTY; 4]
    );
    // A datagram that overlapped itself and is seen again is a repeat, fragment by fragment.
    let overlapped = [v4(7, 0, true, 16), v4(7, 1, true, 16), v4(7, 3, false, 8)];
    assert_eq!(
        run(&[overlapped.clone(), overlapped].concat()),
        [
            Flags::EMPTY,
            OVERLAP,
            Flags::EMPTY,
            DUPLICATE,
            DUPLICATE,
            DUPLICATE
        ]
    );
    // A repeat of the old one that overlaps what a new one has sent is an overlap.
    let wide = v4(7, 0, true, 16);
    let flags = run(&[wide.clone(), v4(7, 2, false, 8), v4(7, 1, true, 8), wide]);
    assert_eq!(flags[3], OVERLAP);
}

#[test]
fn a_repeat_that_is_not_captured_whole_cannot_be_proven() {
    for mut packet in [v4(7, 1, true, 16), v6(1, true, 16)] {
        packet.truncate(packet.len() - 1);
        assert_eq!(run(&[packet.clone(), packet])[1], OVERLAP);
    }
}

/// The first and second fragments overlap.
fn overlapping() -> Vec<Vec<u8>> {
    let on_wire = |data: Vec<u8>| frame(SERVER, CLIENT, &[], 0x0800, &data);
    let six = |data: Vec<u8>| frame(SERVER, CLIENT, &[], 0x86DD, &data);
    let tagged = |vid, data: Vec<u8>| frame(SERVER, CLIENT, &[(0x8100, vid)], 0x0800, &data);
    vec![
        on_wire(v4(7, 0, true, 16)),
        on_wire(v4(7, 1, false, 16)),
        six(v6(0, true, 16)),
        six(v6(1, false, 16)),
        tagged(5, v4(9, 0, true, 16)),
        tagged(6, v4(9, 0, true, 16)),
        tagged(5, v4(9, 0, true, 16)),
    ]
}

fn flagged(file: &[u8]) -> Vec<bool> {
    flow::packets(file)
        .unwrap()
        .map(|p| {
            let p: Packet<'_> = p.unwrap();
            let layered = p.ip.unwrap();
            assert_eq!(p.anomalies.net, layered.flags);
            layered.flags.contains(OVERLAP)
        })
        .collect()
}

#[test]
fn the_flow_view_flags_the_overlapping_packet() {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for data in overlapping() {
        let len = u32::try_from(data.len()).unwrap();
        let time = Timestamp::new(1, 0).unwrap();
        writer.write_record(time, len, &data).unwrap();
    }
    assert_eq!(
        flagged(&writer.into_inner()),
        [false, true, false, true, false, false, false]
    );
}

#[test]
fn the_flow_view_keeps_interfaces_apart() {
    let mut writer = pcapng::Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
    let interfaces = [(); 2].map(|()| writer.interface(linktype::ETHERNET, 0, &[]).unwrap());
    let data = frame(SERVER, CLIENT, &[], 0x0800, &v4(7, 0, true, 16));
    for interface in [interfaces[0], interfaces[1], interfaces[0]] {
        writer
            .packet(&PacketRecord {
                interface,
                ticks: 1,
                original_len: u32::try_from(data.len()).unwrap(),
                data: &data,
                options: &[],
            })
            .unwrap();
    }
    let file = writer.into_inner();
    assert_eq!(flagged(&file), [false; 3]);
    let repeated: Vec<bool> = flow::packets(&file)
        .unwrap()
        .map(|p| p.unwrap().anomalies.net.contains(DUPLICATE))
        .collect();
    assert_eq!(repeated, [false, false, true]);
}

#[test]
fn tcp_options_cut_off_an_ipv6_first_fragment_are_flagged() {
    // A 32-octet TCP header.
    let segment = tcp(&[1; 12], b"");
    let view = |offset, more, len: usize, captured: usize| {
        let mut payload = frag(6, offset, more);
        payload.extend_from_slice(&segment[..len]);
        let mut packet = ip6(44, &payload);
        packet.truncate(48 + captured);
        net::decode(&packet, None).flags
    };
    let chain = Flags::INCOMPLETE_HEADER_CHAIN;
    assert!(view(0, true, 24, 24).contains(chain));
    assert!(!view(0, true, 32, 32).contains(chain));
    // Stated whole and captured short is a short capture, not a short fragment.
    assert!(!view(0, true, 32, 24).contains(chain));
    // Not a first fragment of several: an atomic one and a later one.
    assert!(!view(0, false, 24, 24).contains(chain));
    assert!(!view(1, true, 24, 24).contains(chain));
    // UDP has no options to cut.
    let mut payload = frag(17, 0, true);
    payload.resize(8 + 24, 0x80);
    assert!(!net::decode(&ip6(44, &payload), None).flags.contains(chain));
}

#[test]
fn a_fragment_header_after_the_fragmenting_one_does_not_move_where_the_data_begins() {
    // The first header cuts the datagram up, the second says nothing of it: both fragments' data starts after the
    // first, so the 24 octets after it are octets 0..24, and a later fragment at 16 overlaps them.
    let payload = [frag(44, 0, true), frag(17, 0, false), vec![0; 16]].concat();
    let flags = run(&[ip6(44, &payload), v6(2, false, 8)]);
    assert_eq!(flags, [Flags::EMPTY, OVERLAP]);
}

#[test]
fn a_repeat_of_a_later_ipv6_fragment_is_known_by_its_octets_not_its_next_header() {
    // Only the first fragment's Next Header is part of what is compared (the protocol of the datagram).
    let at = |next_header| ip6(44, &[frag(next_header, 2, true), vec![0; 8]].concat());
    assert_eq!(run(&[at(17), at(6)]), [Flags::EMPTY, DUPLICATE]);
}

#[test]
fn the_first_fragment_to_state_the_end_of_a_datagram_decides_it() {
    let mut tracker = OverlapTracker::new();
    // Two fragments claim to be the last: one ends at 16, the other at 24.
    assert_eq!(observe(&mut tracker, &v4(7, 1, false, 8)), Flags::EMPTY);
    assert_eq!(observe(&mut tracker, &v4(7, 2, false, 8)), Flags::EMPTY);
    // Octets 0..24 are all there, but they do not end where the first one said.
    assert_eq!(observe(&mut tracker, &v4(7, 0, true, 8)), Flags::EMPTY);
    assert_eq!(tracker.tracked(), 1);
}

#[test]
fn a_repeat_of_the_last_fragment_of_an_unfinished_datagram_is_a_duplicate() {
    // Octets 8..16 with no more to come, the first eight never seen.
    let last = v4(7, 1, false, 8);
    assert_eq!(run(&[last.clone(), last]), [Flags::EMPTY, DUPLICATE]);
}

#[test]
fn a_datagram_finished_twice_is_held_once_and_the_cap_forgets_the_oldest_of_the_others() {
    let mut tracker = OverlapTracker::new();
    let finish = |tracker: &mut OverlapTracker, id: u16| {
        let first = observe(tracker, &v4(id, 0, true, 8));
        let last = observe(tracker, &v4(id, 1, false, 8));
        (first, last)
    };
    assert_eq!(finish(&mut tracker, 7), (Flags::EMPTY, Flags::EMPTY));
    // Seen again whole: the first one is replaced, not kept beside it.
    assert_eq!(finish(&mut tracker, 7), (DUPLICATE, DUPLICATE));
    for id in 100..100 + 1023 {
        finish(&mut tracker, id);
    }
    // One more finished datagram makes the cap forget the oldest, which is 7; and one more, the next, 100.
    finish(&mut tracker, 2000);
    assert_eq!(observe(&mut tracker, &v4(7, 0, true, 8)), Flags::EMPTY);
    finish(&mut tracker, 2001);
    assert_eq!(observe(&mut tracker, &v4(100, 0, true, 8)), Flags::EMPTY);
    assert_eq!(observe(&mut tracker, &v4(101, 0, true, 8)), DUPLICATE);
}

/// IEEE 802.1Q tag stacks are what a frame was carried on: a service tag (RFC 7133 Appendix A, 0x88A8) with an
/// identifier is a different VLAN from a customer tag (0x8100) with the same number, and the same tags in another
/// order or depth are another stack. The same fragment on each is not a repeat.
#[test]
fn the_scope_is_the_whole_ordered_tag_stack() {
    let first = v4(7, 0, true, 16);
    let none = ScopeTag::default();
    let stack = |tags: &[ScopeTag]| {
        let mut vlans = [none; 4];
        vlans[..tags.len()].copy_from_slice(tags);
        Scope {
            vlans,
            ..Scope::default()
        }
    };
    let (c5, s5, c6) = (tag(0x8100, 5), tag(0x88A8, 5), tag(0x8100, 6));
    let stacks = [
        stack(&[]),
        stack(&[c5]),
        stack(&[s5]),
        stack(&[c5, c5]),
        stack(&[s5, c5]),
        stack(&[c5, s5]),
        stack(&[c5, c6]),
        stack(&[c6, c5]),
    ];
    let mut tracker = OverlapTracker::new();
    for scope in stacks {
        assert_eq!(
            observe_in(&mut tracker, scope, &first),
            Flags::EMPTY,
            "{scope:?}"
        );
    }
    // The same stack again is the repeat, and an untagged frame is unchanged.
    for scope in stacks {
        assert_eq!(
            observe_in(&mut tracker, scope, &first),
            DUPLICATE,
            "{scope:?}"
        );
    }
}

#[test]
fn the_flow_view_keeps_tag_stacks_apart() {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    let datagram = v4(7, 0, true, 16);
    let tagged: [&[(u16, u16)]; 6] = [
        &[(0x8100, 5)],
        &[(0x88A8, 5)],
        &[(0x88A8, 5), (0x8100, 5)],
        &[(0x8100, 5), (0x88A8, 5)],
        // A tag control word whose priority differs is the same VLAN.
        &[(0x8100, 5 | 0x6000)],
        &[(0x8100, 5)],
    ];
    for tags in tagged {
        let data = frame(SERVER, CLIENT, tags, 0x0800, &datagram);
        let len = u32::try_from(data.len()).unwrap();
        writer
            .write_record(Timestamp::new(1, 0).unwrap(), len, &data)
            .unwrap();
    }
    let file = writer.into_inner();
    let duplicates: Vec<bool> = flow::packets(&file)
        .unwrap()
        .map(|p| p.unwrap().anomalies.net.contains(DUPLICATE))
        .collect();
    assert_eq!(duplicates, [false, false, false, false, true, true]);
}
