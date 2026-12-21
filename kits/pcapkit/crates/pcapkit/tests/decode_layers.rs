//! The layered view of a captured packet and its frame check sequence (`decode.layers`, `link.ethernet`). FCS
//! length: draft-ietf-opsawg-pcap-09 section 4; draft-ietf-opsawg-pcapng-06 sections 4.2 and 4.3.1.

mod flow_common;
mod net_common;
mod pcapng_common;

use flow_common::{CLIENT, SERVER, frame};
use net_common::{ip4, ip4_with, ip6, seal4, seal6, udp};
use pcapkit::decode::{Anomalies, Captured, Layers, layers};
use pcapkit::link::{Error as LinkError, Link, Protocol, Unsupported, ethernet, split_fcs};
use pcapkit::net::{self, Flags, Network, Transport};
use pcapkit::pcap::{self, linktype};
use pcapkit::pcapng::{self, Block, Endian, RawOption};
use pcapkit::{LinkType, Timestamp};

const FCS: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
const ETHERNET: LinkType = linktype::ETHERNET;

fn ether(kind: u16, data: &[u8]) -> Vec<u8> {
    frame(SERVER, CLIENT, &[], kind, data)
}

fn good_udp() -> Vec<u8> {
    ip4(17, &seal4(17, udp(b"hello"), 6))
}

fn with_fcs(mut frame: Vec<u8>) -> Vec<u8> {
    frame.extend(FCS);
    frame
}

fn view(data: &[u8], fcs_len: usize) -> Layers<'_> {
    let mut captured = Captured::new(ETHERNET, data);
    captured.fcs_len = fcs_len;
    layers(captured)
}

#[test]
fn every_layer_of_a_tagged_udp_packet() {
    let bytes = frame(
        SERVER,
        CLIENT,
        &[(0x88A8, 5), (0x8100, 7)],
        0x0800,
        &good_udp(),
    );
    let got = layers(Captured::new(ETHERNET, &bytes));
    assert!(matches!(got.link, Some(Link::Ethernet(_))));
    let vids: Vec<u16> = got.vlans().iter().map(|t| t.vid).collect();
    assert_eq!(vids, [5, 7]);
    assert!(matches!(got.network(), Some(Network::V4(_))));
    assert!(matches!(got.transport(), Some(Transport::Udp(u)) if u.dst_port == 67));
    assert_eq!(got.payload, b"hello");
    assert_eq!(got.fcs, None);
    assert_eq!(got.anomalies, Anomalies::default());
    assert!(got.anomalies.is_empty());

    let v6 = ether(0x86DD, &ip6(17, &seal6(17, udp(b"six"), 6)));
    let got = layers(Captured::new(ETHERNET, &v6));
    assert!(matches!(got.network(), Some(Network::V6(_))));
    assert_eq!((got.payload, got.anomalies.is_empty()), (&b"six"[..], true));
}

#[test]
fn frame_data_keeps_the_frame_check_sequence_and_the_view_reports_it() {
    let bytes = with_fcs(ether(0x0800, &good_udp()));
    let got = view(&bytes, 4);
    let Some(Link::Ethernet(frame)) = got.link else {
        panic!("not Ethernet");
    };
    // Pinned: nothing is stripped from the frame.
    assert_eq!(frame.data, &bytes[14..]);
    assert_eq!(ethernet(&bytes).unwrap().data, &bytes[14..]);
    assert_eq!(got.fcs, Some(&FCS[..]));
    assert_eq!(got.payload, b"hello");
    assert!(got.anomalies.is_empty());
}

#[test]
fn the_network_layer_never_reads_the_frame_check_sequence() {
    // The total length claims the four octets that are the frame check sequence.
    let mut packet = good_udp();
    let claimed = u16::try_from(packet.len() + 4).unwrap();
    packet[2..4].copy_from_slice(&claimed.to_be_bytes());
    let bytes = with_fcs(ether(0x0800, &packet));
    let got = view(&bytes, 4);
    let Some(Network::V4(v4)) = got.network() else {
        panic!("no IPv4");
    };
    assert_eq!(v4.payload, &packet[20..]);
    // The frame is whole, so what the total length claims is wrong, not missing (RFC 791 3.1).
    assert!(got.anomalies.flags.contains(Flags::BAD_LENGTH));
    assert!(!got.anomalies.flags.contains(Flags::TRUNCATED));

    // Data of a type that is not decoded, and of a link type that is not decoded, excludes it too.
    let arp = with_fcs(ether(0x0806, b"arp"));
    let got = view(&arp, 4);
    assert_eq!((got.payload, got.fcs), (&b"arp"[..], Some(&FCS[..])));
    let mut other = Captured::new(LinkType(101), &arp);
    other.fcs_len = 4;
    let got = layers(other);
    assert_eq!(got.payload, &arp[..arp.len() - 4]);
    assert_eq!(
        got.link,
        Some(Link::Unsupported {
            link_type: LinkType(101),
            data: &arp
        })
    );
}

#[test]
fn a_short_capture_loses_the_frame_check_sequence_first() {
    let whole = with_fcs(ether(0x0800, &good_udp()));
    let original = u32::try_from(whole.len()).unwrap();
    for missing in 0..=6 {
        let mut captured = Captured::new(ETHERNET, &whole[..whole.len() - missing]);
        captured.original_len = original;
        captured.fcs_len = 4;
        let got = layers(captured);
        let kept = 4usize.saturating_sub(missing);
        assert_eq!(got.fcs.map_or(0, <[u8]>::len), kept, "{missing} missing");
        assert_eq!(got.anomalies.flags.contains(Flags::TRUNCATED), missing != 0);
        // Up to four missing octets are all sequence, so the datagram is whole.
        let want = &b"hello"[..5 - missing.saturating_sub(4)];
        assert_eq!(got.payload, want, "{missing} missing");
    }
    assert_eq!(split_fcs(b"abcdef", 4, 1), (&b"abc"[..], &b"def"[..]));
    assert_eq!(split_fcs(b"ab", 4, 9), (&b"ab"[..], &b""[..]));
    assert_eq!(split_fcs(b"ab", 4, 0), (&b""[..], &b"ab"[..]));
}

#[test]
fn a_frame_check_sequence_longer_than_the_data_is_flagged() {
    let bytes = ether(0x0800, b"ab");
    let got = view(&bytes, 4);
    assert!(got.anomalies.fcs_overrun);
    assert_eq!((got.fcs, got.payload), (Some(&b"ab"[..]), &b""[..]));
    assert!(got.anomalies.net_error.is_some());
    assert!(!view(&bytes, 2).anomalies.fcs_overrun);
}

#[test]
fn anomalies_are_flagged() {
    let flags = |bytes: &[u8]| layers(Captured::new(ETHERNET, bytes)).anomalies.flags;

    let mut bad = good_udp();
    *bad.last_mut().unwrap() ^= 1;
    assert!(flags(&ether(0x0800, &bad)).contains(Flags::BAD_CHECKSUM));
    let mut bad = good_udp();
    bad[10] ^= 1;
    assert!(flags(&ether(0x0800, &bad)).contains(Flags::BAD_CHECKSUM));

    let fragment = ip4_with(17, 0x2000, &[], &udp(b"first"));
    assert!(flags(&ether(0x0800, &fragment)).contains(Flags::FRAGMENT));

    let mut datagram = udp(b"x");
    datagram[5] = 200;
    assert!(flags(&ether(0x0800, &ip4(17, &datagram))).contains(Flags::BAD_LENGTH));

    // An LLC frame whose length field states more than it holds.
    let llc = ether(9, b"\x42\x42\x03");
    assert!(flags(&llc).contains(Flags::BAD_LENGTH));
    let mut cut = Captured::new(ETHERNET, &llc);
    cut.original_len = 23;
    assert_eq!(layers(cut).anomalies.flags, Flags::TRUNCATED);
    assert!(flags(&ether(3, b"\x42\x42\x03")).is_empty());

    let bytes = ether(0x0800, &good_udp());
    let mut over = Captured::new(ETHERNET, &bytes);
    over.original_len = 3;
    assert!(layers(over).anomalies.exceeds_original);

    let short = layers(Captured::new(ETHERNET, &bytes[..13]));
    assert_eq!(
        short.anomalies.link_error,
        Some(LinkError::Truncated { need: 14, have: 13 })
    );
    assert_eq!((short.link, short.payload), (None, &bytes[..13]));

    let wrong = ether(0x0800, &ip6(59, b""));
    assert_eq!(
        layers(Captured::new(ETHERNET, &wrong)).anomalies.net_error,
        Some(net::Error::BadVersion { found: 6 })
    );

    let arp = ether(0x0806, b"who");
    let got = layers(Captured::new(ETHERNET, &arp));
    assert!(got.anomalies.is_empty() && got.ip.is_none());
    assert!(matches!(
        got.link,
        Some(Link::Ethernet(f))
            if f.protocol == Protocol::Unsupported(Unsupported::EtherType(0x0806))
    ));
}

#[test]
fn a_pcap_header_gives_the_length_in_16_bit_words() {
    let bytes = with_fcs(ether(0x0800, &good_udp()));
    let mut header = pcap::Header::new(
        pcap::ByteOrder::Little,
        pcap::Resolution::Micros,
        65_535,
        ETHERNET,
    )
    .unwrap();
    let file = |header| {
        let mut writer = pcap::Writer::new(Vec::new(), header).unwrap();
        writer
            .write_record(
                Timestamp::new(1, 0).unwrap(),
                u32::try_from(bytes.len()).unwrap(),
                &bytes,
            )
            .unwrap();
        writer.into_inner()
    };
    // FCS len 2 in bits 0 to 3 (the most significant), P in bit 5.
    header.link_info |= 0x2400_0000;
    let with = file(header);
    let mut reader = pcap::Reader::new(&with).unwrap();
    let header_read = *reader.header();
    let record = reader.next().unwrap().unwrap();
    let captured = Captured::pcap(&header_read, &record);
    assert_eq!(captured.fcs_len, 4);
    assert_eq!(layers(captured).fcs, Some(&FCS[..]));

    // Without the P bit the field says nothing.
    header.link_info &= !0x0400_0000;
    assert_eq!(Captured::pcap(&header, &record).fcs_len, 0);
}

/// The `(if_fcslen, fcs_len)` of the interface and the lengths of the one packet of a written file.
fn pcapng_lengths(
    endian: Endian,
    if_fcslen: Option<&[u8]>,
    flags: Option<u32>,
) -> (Option<u8>, Option<usize>, Option<usize>, usize) {
    let bytes = with_fcs(ether(0x0800, &good_udp()));
    let interface_options: Vec<RawOption<'_>> = if_fcslen
        .map(|value| RawOption {
            code: pcapng::OPT_IF_FCSLEN,
            value,
        })
        .into_iter()
        .collect();
    let word = flags.map(|f| endian.u32_bytes(f));
    let packet_options: Vec<RawOption<'_>> = word
        .iter()
        .map(|value| RawOption {
            code: pcapng::OPT_EPB_FLAGS,
            value,
        })
        .collect();
    let mut writer = pcapng::Writer::new(Vec::new(), endian, &[]).unwrap();
    let id = writer.interface(ETHERNET, 0, &interface_options).unwrap();
    writer
        .packet(&pcapng::PacketRecord {
            interface: id,
            ticks: 0,
            original_len: u32::try_from(bytes.len()).unwrap(),
            data: &bytes,
            options: &packet_options,
        })
        .unwrap();
    let file = writer.into_inner();
    let blocks: Vec<Block<'_>> = pcapng::Reader::new(&file).map(Result::unwrap).collect();
    let [_, Block::InterfaceDescription(i), Block::EnhancedPacket(p)] = &blocks[..] else {
        panic!("unexpected blocks");
    };
    let captured = Captured::pcapng(i, p);
    (i.if_fcslen(), i.fcs_len(), p.fcs_len(), captured.fcs_len)
}

#[test]
fn pcapng_states_the_length_per_interface_and_per_packet() {
    for endian in [Endian::Little, Endian::Big] {
        let lengths = |option: Option<&[u8]>, flags| pcapng_lengths(endian, option, flags);
        assert_eq!(lengths(None, None), (None, None, None, 0));
        // Bits, as the draft's text says.
        assert_eq!(lengths(Some(&[32]), None), (Some(32), Some(4), None, 4));
        assert_eq!(lengths(Some(&[16]), None), (Some(16), Some(2), None, 2));
        // Octets, as the draft's example says.
        assert_eq!(lengths(Some(&[4]), None), (Some(4), Some(4), None, 4));
        assert_eq!(lengths(Some(&[0]), None), (Some(0), Some(0), None, 0));
        assert_eq!(lengths(Some(&[13]), None), (Some(13), None, None, 0));
        // Bits 5 to 8 of the flags word override the interface; its other bits are not the length.
        assert_eq!(
            lengths(Some(&[32]), Some(2 << 5 | 0xFFFF_0E1F)),
            (Some(32), Some(4), Some(2), 2)
        );
        assert_eq!(lengths(None, Some(4 << 5)), (None, None, Some(4), 4));
        assert_eq!(lengths(Some(&[32]), Some(1)), (Some(32), Some(4), None, 4));
    }
}

#[test]
fn an_if_fcslen_of_the_wrong_size_states_nothing() {
    use pcapng_common::{END, block, opt, shb, u16b, u32b};
    let e = Endian::Little;
    let interface = [
        &u16b(e, 1)[..],
        &[0, 0],
        &u32b(e, 0),
        &opt(e, pcapng::OPT_IF_FCSLEN, &[32, 0]),
        &END,
    ]
    .concat();
    let file = [shb(e), block(e, 1, &interface)].concat();
    // A strict reader refuses the option (draft 3.5, Table 3: one octet); a lenient one reports it and ignores it.
    assert!(pcapng::Reader::new(&file).any(|b| b.is_err()));
    let blocks: Vec<Block<'_>> = pcapng::Reader::lenient(&file).map(Result::unwrap).collect();
    let Block::InterfaceDescription(i) = &blocks[1] else {
        panic!("no interface");
    };
    assert_eq!((i.if_fcslen(), i.fcs_len()), (None, None));
    assert_eq!(i.option_anomalies().first_invalid_length, Some(13));
}

/// `SplitMix64`.
struct Prng(u64);

impl Prng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % bound.max(1) as u64).unwrap()
    }
}

/// Calls the decoder and checks what holds for any input.
fn check(captured: Captured<'_>) {
    let got = layers(captured);
    let _ = (got.vlans(), got.network(), got.transport());
    let fcs = got.fcs.map_or(0, <[u8]>::len);
    assert!(fcs <= captured.fcs_len);
    assert!(got.payload.len() + fcs <= captured.data.len());
    // The payload never reaches into the frame check sequence.
    if let Some(fcs) = got.fcs.filter(|_| !got.payload.is_empty()) {
        assert!(got.payload.as_ptr_range().end <= fcs.as_ptr_range().start);
    }
}

#[test]
fn no_mutation_panics() {
    let mut fixtures: Vec<Vec<u8>> = net_common::valid_packets()
        .into_iter()
        .map(|p| {
            let kind = if p[0] >> 4 == 4 { 0x0800 } else { 0x86DD };
            with_fcs(frame(SERVER, CLIENT, &[(0x8100, 1)], kind, &p))
        })
        .collect();
    fixtures.push(with_fcs(ether(0x0040, b"\xAA\xAA\x03\0\0\0\x08\x00")));
    let mut random = Prng(0x6465_636F_6465);
    for fixture in &fixtures {
        for at in 0..fixture.len() {
            for value in [0, 1, 4, 0x0F, 0x45, 0x60, 0x81, 0xFF, fixture[at] ^ 0x80] {
                let mut mutant = fixture.clone();
                mutant[at] = value;
                let end = if random.below(2) == 0 {
                    mutant.len()
                } else {
                    random.below(mutant.len() + 1)
                };
                for data in [&mutant[..end], &mutant[..at]] {
                    check(Captured {
                        link_type: if random.below(8) == 0 {
                            LinkType(u32::try_from(random.below(300)).unwrap())
                        } else {
                            ETHERNET
                        },
                        data,
                        original_len: u32::try_from(random.below(fixture.len() + 8)).unwrap(),
                        fcs_len: [0, 2, 4, 15, usize::MAX][random.below(5)],
                    });
                }
            }
        }
    }
}

#[test]
fn an_ip_length_beyond_the_data_is_bad_in_a_whole_frame_and_truncated_in_a_cut_one() {
    // RFC 791 3.1: Total Length is the datagram's length; RFC 8200 3: Payload Length is what follows the header.
    let mut v4 = good_udp();
    v4[2..4].copy_from_slice(&200u16.to_be_bytes());
    let mut v6 = ip6(17, &seal6(17, udp(b"six"), 6));
    v6[4..6].copy_from_slice(&200u16.to_be_bytes());
    for (kind, packet) in [(0x0800, v4), (0x86DD, v6)] {
        let bytes = ether(kind, &packet);
        let got = layers(Captured::new(ETHERNET, &bytes));
        assert!(got.anomalies.flags.contains(Flags::BAD_LENGTH), "{kind:x}");
        assert!(!got.anomalies.flags.contains(Flags::TRUNCATED), "{kind:x}");

        // The same bytes of a frame that had more: the capture was cut and the length may be right.
        let mut cut = Captured::new(ETHERNET, &bytes);
        cut.original_len = 214;
        let got = layers(cut);
        assert!(got.anomalies.flags.contains(Flags::TRUNCATED), "{kind:x}");
        assert!(!got.anomalies.flags.contains(Flags::BAD_LENGTH), "{kind:x}");
    }
}
