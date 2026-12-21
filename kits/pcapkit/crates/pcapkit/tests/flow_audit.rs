//! Audit probes of the flow view against the link rows (`link.ethernet`, `link.vlan`, `link.unsupported`),
//! `flow.iter`, `hv.extract.udp` and `hv.extract.tcp`, with frames built octet by octet.
//!
//! Sources: the IANA "Ethertypes" registry (0000-05DC is the IEEE 802.3 length field; 8100 is the C-Tag; 88A8 is the
//! S-Tag; no record for 9100), RFC 9542 section 3 (an `EtherType` is 0x0600 or more, a length is less than 0x5DD,
//! 0x8870 stands for a length of no stated value, SNAP is `xx-xx-AA-AA-03-yy-yy-yy-zz-zz`), RFC 791 (total length),
//! RFC 8200 (extension headers, fragments), RFC 768 (UDP).

mod flow_common;

use flow_common::{BROADCAST, CLIENT, SERVER, frame, ipv4, ipv6, tcp, udp};
use pcapkit::flow::{self, Direction, Packet, PortFilter, Protocol};
use pcapkit::link::{Link, MacAddr, Unsupported};
use pcapkit::net::Flags;
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use pcapkit::pcapng::{self, Endian, PacketRecord, RawOption};
use pcapkit::{LinkType, Timestamp};

fn at(secs: u64, nanos: u32) -> Timestamp {
    Timestamp::new(secs, nanos).unwrap()
}

fn pcap_file(order: ByteOrder, frames: &[Vec<u8>]) -> Vec<u8> {
    let header = Header::new(order, Resolution::Micros, 262_144, linktype::ETHERNET).unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for (second, data) in (10..).zip(frames) {
        let len = u32::try_from(data.len()).unwrap();
        writer.write_record(at(second, 0), len, data).unwrap();
    }
    writer.into_inner()
}

fn pcapng_file(endian: Endian, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut writer = pcapng::Writer::new(Vec::new(), endian, &[]).unwrap();
    let interface = writer.interface(linktype::ETHERNET, 0, &[]).unwrap();
    for (second, data) in (10..).zip(frames) {
        let ticks = writer.ticks(interface, at(second, 0)).unwrap();
        writer
            .packet(&PacketRecord {
                interface,
                ticks,
                original_len: u32::try_from(data.len()).unwrap(),
                data,
                options: &[],
            })
            .unwrap();
    }
    writer.into_inner()
}

/// The packets of every file shape the crate reads: both formats, both byte orders.
fn every_shape(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    vec![
        pcap_file(ByteOrder::Little, frames),
        pcap_file(ByteOrder::Big, frames),
        pcapng_file(Endian::Little, frames),
        pcapng_file(Endian::Big, frames),
    ]
}

fn read(file: &[u8]) -> Vec<Packet<'_>> {
    flow::packets(file).unwrap().map(Result::unwrap).collect()
}

/// Every shape gives the same packets, and returns them.
fn same_everywhere(frames: &[Vec<u8>], check: impl Fn(&[Packet<'_>])) {
    for file in every_shape(frames) {
        check(&read(&file));
    }
}

fn udp_over_ip(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    ipv4(
        17,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &udp(source_port, destination_port, payload),
    )
}

#[test]
fn stacked_tags_of_both_kinds_reach_the_ports() {
    // IANA: 88A8 is the S-Tag and 8100 the C-Tag.
    let ip = udp_over_ip(68, 67, b"x");
    let frames = [
        frame(
            SERVER,
            CLIENT,
            &[(0x88A8, 0x0064), (0x8100, 0x0007)],
            0x0800,
            &ip,
        ),
        frame(
            SERVER,
            CLIENT,
            &[(0x8100, 0x0064), (0x8100, 0x0007)],
            0x0800,
            &ip,
        ),
        frame(
            SERVER,
            CLIENT,
            &[(0x88A8, 1), (0x88A8, 2), (0x8100, 3)],
            0x0800,
            &ip,
        ),
    ]
    .to_vec();
    same_everywhere(&frames, |packets| {
        let depth: Vec<_> = packets
            .iter()
            .map(|p| match p.link {
                Some(Link::Ethernet(f)) => f.vlans.as_slice().len(),
                _ => 99,
            })
            .collect();
        assert_eq!(depth, [2, 2, 3]);
        for p in packets {
            assert_eq!(p.protocol, Protocol::Udp);
            assert_eq!(p.udp().unwrap().dst_port, 67);
            assert_eq!(p.payload, b"x");
            assert!(p.anomalies.is_empty(), "{p:?}");
        }
    });
}

#[test]
fn ethertype_9100_is_not_a_tag() {
    // The IANA "Ethertypes" registry has no record for 9100, so the bytes behind it are not read as a tag: the
    // frame is reported with its number, and the IPv4 packet inside is not reached.
    let ip = udp_over_ip(68, 67, b"x");
    let mut body = vec![0x00, 0x01, 0x08, 0x00];
    body.extend(&ip);
    let frames = vec![frame(SERVER, CLIENT, &[], 0x9100, &body)];
    same_everywhere(&frames, |packets| {
        let Some(Link::Ethernet(f)) = packets[0].link else {
            panic!("no frame");
        };
        assert_eq!(f.vlans.as_slice(), []);
        assert_eq!(
            f.protocol,
            pcapkit::link::Protocol::Unsupported(Unsupported::EtherType(0x9100))
        );
        assert_eq!(packets[0].protocol, Protocol::Other);
    });
}

#[test]
fn the_split_between_length_and_type_is_at_1500_and_1536() {
    // RFC 9542 section 3: an EtherType is 0x0600 or more, a length is less than 0x5DD; IANA: 0000-05DC is a length.
    let ip = udp_over_ip(68, 67, b"x");
    let snap = |length: u16| {
        let mut body = vec![170, 170, 3, 0, 0, 0, 0x08, 0x00];
        body.extend(&ip);
        frame(SERVER, CLIENT, &[], length, &body)
    };
    // A SNAP frame naming IPv4 is reported, not decoded, whatever its length: IP is not reached through LLC.
    let frames = vec![
        snap(u16::try_from(8 + ip.len()).unwrap()),
        snap(1500),
        snap(0x05DD),
        snap(0x0600),
        snap(0x8870),
    ];
    same_everywhere(&frames, |packets| {
        let found: Vec<_> = packets
            .iter()
            .map(|p| match p.link {
                Some(Link::Ethernet(f)) => f.protocol,
                _ => panic!(),
            })
            .collect();
        let snap = Unsupported::Snap {
            oui: [0; 3],
            protocol: 0x0800,
        };
        assert_eq!(found[0], pcapkit::link::Protocol::Unsupported(snap));
        assert_eq!(found[1], pcapkit::link::Protocol::Unsupported(snap));
        assert_eq!(
            found[2],
            pcapkit::link::Protocol::Unsupported(Unsupported::UndefinedType(0x05DD))
        );
        assert_eq!(
            found[3],
            pcapkit::link::Protocol::Unsupported(Unsupported::EtherType(0x0600))
        );
        assert_eq!(found[4], pcapkit::link::Protocol::Unsupported(snap));
        assert!(packets.iter().all(|p| p.protocol == Protocol::Other));
    });
}

#[test]
fn a_jumbo_frame_is_read_whole() {
    let payload = vec![0xAB; 8_900];
    let ip = udp_over_ip(1000, 4011, &payload);
    let frames = vec![frame(SERVER, CLIENT, &[], 0x0800, &ip)];
    same_everywhere(&frames, |packets| {
        assert_eq!(packets[0].payload.len(), 8_900);
        assert!(packets[0].anomalies.is_empty());
    });
}

#[test]
fn padding_after_the_ip_packet_is_trimmed_in_every_shape() {
    // RFC 791: the total length bounds the datagram; what a link adds after it is not part of it.
    let ip = udp_over_ip(68, 67, b"hi");
    let mut padded = frame(SERVER, CLIENT, &[], 0x0800, &ip);
    padded.resize(60, 0xEE);
    let mut tagged = frame(SERVER, CLIENT, &[(0x8100, 5)], 0x0800, &ip);
    tagged.resize(64, 0);
    // A runt with no padding at all.
    let runt = frame(SERVER, CLIENT, &[], 0x0800, &ip);
    let frames = vec![padded, tagged, runt];
    same_everywhere(&frames, |packets| {
        for p in packets {
            assert_eq!(p.payload, b"hi");
            assert!(p.anomalies.is_empty(), "{p:?}");
        }
    });
}

#[test]
fn ipv6_payload_length_trims_the_padding_and_extension_headers_are_walked() {
    // RFC 8200: Payload Length counts the extension headers; the upper-layer protocol is found past them.
    let datagram = udp(546, 547, b"solicit");
    let mut chain = vec![60, 0, 1, 4, 0, 0, 0, 0]; // hop-by-hop (padN), next = destination options
    chain.extend([17, 0, 1, 4, 0, 0, 0, 0]); // destination options, next = UDP
    chain.extend(&datagram);
    let packet = ipv6(0, &chain);
    let mut padded = frame(SERVER, CLIENT, &[], 0x86DD, &packet);
    padded.resize(padded.len() + 12, 0);
    let frames = vec![padded];
    same_everywhere(&frames, |packets| {
        assert_eq!(packets[0].protocol, Protocol::Udp);
        assert_eq!(packets[0].udp().unwrap().dst_port, 547);
        assert_eq!(packets[0].payload, b"solicit");
        assert!(packets[0].anomalies.is_empty(), "{:?}", packets[0]);
    });
}

fn v4_fragment(offset_words: u16, more: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x45, 0];
    out.extend(u16::try_from(20 + payload.len()).unwrap().to_be_bytes());
    out.extend([0x12, 0x34]);
    let field = offset_words | if more { 0x2000 } else { 0 };
    out.extend(field.to_be_bytes());
    out.extend([64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    out.extend_from_slice(payload);
    out
}

fn v6_fragment(offset_words: u16, more: bool, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![17, 0];
    body.extend((offset_words << 3 | u16::from(more)).to_be_bytes());
    body.extend([0, 0, 0, 9]);
    body.extend_from_slice(payload);
    ipv6(44, &body)
}

#[test]
fn a_later_fragment_has_no_ports_and_never_matches_a_port_filter() {
    // RFC 791: only the fragment at offset 0 holds the UDP header. RFC 8200: likewise for the fragment header.
    let whole = udp(68, 67, &[7; 24]);
    let (first, rest) = whole.split_at(16);
    let frames = vec![
        frame(SERVER, CLIENT, &[], 0x0800, &v4_fragment(0, true, first)),
        frame(SERVER, CLIENT, &[], 0x0800, &v4_fragment(2, false, rest)),
        frame(SERVER, CLIENT, &[], 0x86DD, &v6_fragment(0, true, first)),
        frame(SERVER, CLIENT, &[], 0x86DD, &v6_fragment(2, false, rest)),
    ];
    let mut filter = PortFilter::default();
    filter.udp.insert(67);
    same_everywhere(&frames, |packets| {
        let kept: Vec<_> = packets
            .iter()
            .filter(|p| filter.matches(p))
            .map(|p| p.index)
            .collect();
        assert_eq!(kept, [0, 2]);
        for p in packets {
            assert_eq!(p.protocol, Protocol::Udp);
            assert!(p.anomalies.net.contains(Flags::FRAGMENT));
        }
        for later in [&packets[1], &packets[3]] {
            assert_eq!(later.source.unwrap().port, None);
            assert_eq!(later.destination.unwrap().port, None);
            assert!(later.udp().is_none());
            // The fragment's data is reported as the payload, not as a datagram.
            assert_eq!(later.payload, rest);
        }
        for first_fragment in [&packets[0], &packets[2]] {
            assert_eq!(first_fragment.destination.unwrap().port, Some(67));
        }
    });
}

#[test]
fn the_port_sets_of_dhcp_tftp_pxe_and_http_select_by_transport_and_either_end() {
    let udp_frame = |s, d| frame(SERVER, CLIENT, &[], 0x0800, &udp_over_ip(s, d, b"p"));
    let tcp_frame = |s, d| {
        let ip = ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp(s, d, 1, 0x10, b"t"));
        frame(SERVER, CLIENT, &[], 0x0800, &ip)
    };
    let frames = vec![
        udp_frame(68, 67),       // 0 DHCP client to server
        udp_frame(67, 68),       // 1 server to client
        udp_frame(40_000, 69),   // 2 TFTP
        udp_frame(4011, 40_001), // 3 PXE proxy reply
        tcp_frame(50_000, 80),   // 4
        tcp_frame(443, 50_000),  // 5
        tcp_frame(50_001, 8080), // 6
        tcp_frame(50_002, 67),   // 7 TCP on a UDP port
        udp_frame(50_003, 80),   // 8 UDP on a TCP port
    ];
    let mut filter = PortFilter::default();
    filter.udp.extend([67, 68, 69, 4011]);
    filter.tcp.extend([80, 443, 8080]);
    same_everywhere(&frames, |packets| {
        let kept: Vec<_> = packets
            .iter()
            .filter(|p| filter.matches(p))
            .map(|p| p.index)
            .collect();
        assert_eq!(kept, [0, 1, 2, 3, 4, 5, 6]);
    });
}

#[test]
fn direction_is_by_mac_in_every_shape() {
    let ip = udp_over_ip(68, 67, b"x");
    let frames = vec![
        frame(SERVER, CLIENT, &[], 0x0800, &ip),
        frame(CLIENT, SERVER, &[], 0x0800, &ip),
        frame(BROADCAST, CLIENT, &[(0x8100, 3)], 0x0800, &ip),
        // The group bit: a multicast destination is received by every machine on the segment.
        frame([0x01, 0, 0x5E, 0, 0, 1], SERVER, &[], 0x0800, &ip),
        frame(SERVER, [9; 6], &[], 0x0800, &ip),
    ];
    same_everywhere(&frames, |packets| {
        let got: Vec<_> = packets
            .iter()
            .map(|p| p.direction(MacAddr(CLIENT)).unwrap())
            .collect();
        assert_eq!(
            got,
            [
                Direction::Sent,
                Direction::Received,
                Direction::Sent,
                Direction::Received,
                Direction::Other
            ]
        );
    });
}

fn option(code: u16, value: &[u8]) -> RawOption<'_> {
    RawOption { code, value }
}

#[test]
fn the_same_packet_on_two_interfaces_stays_two_packets_and_keeps_its_own_time() {
    let mut writer = pcapng::Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
    // Microseconds (the default), nanoseconds, and two to the minus ten seconds.
    let a = writer.interface(linktype::ETHERNET, 0, &[]).unwrap();
    let b = writer
        .interface(
            linktype::ETHERNET,
            0,
            &[option(pcapng::OPT_IF_TSRESOL, &[9])],
        )
        .unwrap();
    let c = writer
        .interface(
            linktype::ETHERNET,
            0,
            &[option(pcapng::OPT_IF_TSRESOL, &[0x8A])],
        )
        .unwrap();
    let ip = v4_fragment(0, true, &udp(68, 67, &[1; 16])[..16]);
    let data = frame(SERVER, CLIENT, &[], 0x0800, &ip);
    let time = at(1_700_000_000, 500_000_000);
    for interface in [a, b, c, a] {
        let ticks = writer.ticks(interface, time).unwrap();
        writer
            .packet(&PacketRecord {
                interface,
                ticks,
                original_len: u32::try_from(data.len()).unwrap(),
                data: &data,
                options: &[],
            })
            .unwrap();
    }
    let file = writer.into_inner();
    let packets = read(&file);
    assert_eq!(packets.len(), 4);
    assert_eq!(
        packets.iter().map(|p| p.interface).collect::<Vec<_>>(),
        [0, 1, 2, 0]
    );
    for p in &packets[..3] {
        assert_eq!(p.time, Some(time));
        // Seen once on its own interface: not a duplicate of the copy on another.
        assert!(
            !p.anomalies.net.contains(Flags::DUPLICATE_FRAGMENT),
            "{p:?}"
        );
        assert_eq!(p.data, &data[..]);
    }
    // The same fragment again on the same interface is the one that repeats.
    assert!(packets[3].anomalies.net.contains(Flags::DUPLICATE_FRAGMENT));
    assert!(!packets[3].anomalies.time_backwards);
}

#[test]
fn packets_keep_the_link_type_and_section_of_their_interface() {
    let mut writer = pcapng::Writer::new(Vec::new(), Endian::Big, &[]).unwrap();
    let ethernet = writer.interface(linktype::ETHERNET, 0, &[]).unwrap();
    let other = writer.interface(LinkType(101), 0, &[]).unwrap();
    let ip = udp_over_ip(68, 67, b"x");
    let data = frame(SERVER, CLIENT, &[], 0x0800, &ip);
    for (interface, bytes) in [(ethernet, &data[..]), (other, &ip[..])] {
        writer
            .packet(&PacketRecord {
                interface,
                ticks: 1,
                original_len: u32::try_from(bytes.len()).unwrap(),
                data: bytes,
                options: &[],
            })
            .unwrap();
    }
    let file = writer.into_inner();
    let packets = read(&file);
    assert_eq!(packets[0].protocol, Protocol::Udp);
    assert_eq!(packets[1].link_type, LinkType(101));
    assert_eq!(packets[1].protocol, Protocol::Other);
    assert_eq!(packets[1].payload, &ip[..]);
}

/// One pcapng block built by hand, in the byte order of `big`.
fn block(big: bool, kind: u32, body: &[u8]) -> Vec<u8> {
    let u32b = |v: u32| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut padded = body.to_vec();
    padded.resize(body.len().next_multiple_of(4), 0);
    let total = u32::try_from(padded.len() + 12).unwrap();
    let mut out = Vec::new();
    out.extend(u32b(kind));
    out.extend(u32b(total));
    out.extend(padded);
    out.extend(u32b(total));
    out
}

fn hand_option(big: bool, code: u16, value: &[u8]) -> Vec<u8> {
    let u16b = |v: u16| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut out = Vec::new();
    out.extend(u16b(code));
    out.extend(u16b(u16::try_from(value.len()).unwrap()));
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// A section header, then one interface description per entry of `options` (each already encoded), then one
/// enhanced packet per `(interface, ticks, data)`. Layout: draft-ietf-opsawg-pcapng sections 4.1 to 4.3.
fn hand_pcapng(big: bool, interfaces: &[Vec<u8>], packets: &[(u32, u64, &[u8])]) -> Vec<u8> {
    let u16b = |v: u16| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let u32b = |v: u32| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut header = Vec::new();
    header.extend(u32b(0x1A2B_3C4D));
    header.extend(u16b(1));
    header.extend(u16b(0));
    header.extend(if big {
        (-1i64).to_be_bytes()
    } else {
        (-1i64).to_le_bytes()
    });
    let mut out = block(big, 0x0A0D_0D0A, &header);
    for options in interfaces {
        let mut body = Vec::new();
        body.extend(u16b(1));
        body.extend(u16b(0));
        body.extend(u32b(0));
        body.extend(options);
        out.extend(block(big, 1, &body));
    }
    for &(interface, ticks, data) in packets {
        let mut body = Vec::new();
        body.extend(u32b(interface));
        body.extend(u32b(u32::try_from(ticks >> 32).unwrap()));
        body.extend(u32b(u32::try_from(ticks & 0xFFFF_FFFF).unwrap()));
        body.extend(u32b(u32::try_from(data.len()).unwrap()));
        body.extend(u32b(u32::try_from(data.len()).unwrap()));
        body.extend(data);
        out.extend(block(big, 6, &body));
    }
    out
}

#[test]
fn each_interface_counts_its_own_ticks() {
    // draft-ietf-opsawg-pcapng 4.2: if_tsresol with the top bit clear is a power of ten, with it set a power of two,
    // absent is 10^-6; if_tsoffset is added in seconds. Every interface below says 1_700_000_000.25 s.
    let data = frame(SERVER, CLIENT, &[], 0x0800, &udp_over_ip(68, 67, b"x"));
    let secs: u64 = 1_700_000_000;
    for big in [false, true] {
        let offset = |seconds: i64| {
            let value = if big {
                seconds.to_be_bytes()
            } else {
                seconds.to_le_bytes()
            };
            hand_option(big, 14, &value)
        };
        let interfaces = vec![
            vec![], // 10^-6 by default
            hand_option(big, 9, &[9]),
            hand_option(big, 9, &[3]),
            hand_option(big, 9, &[0x8A]),
            hand_option(big, 9, &[0]),
            [hand_option(big, 9, &[6]), offset(100)].concat(),
            [hand_option(big, 9, &[0x80]), offset(-5)].concat(),
        ];
        let ticks = [
            secs * 1_000_000 + 250_000,
            secs * 1_000_000_000 + 250_000_000,
            secs * 1_000 + 250,
            secs * 1024 + 256,
            secs, // whole seconds: the quarter second cannot be said
            (secs - 100) * 1_000_000 + 250_000,
            secs + 5, // 2^0 is one second
        ];
        let packets: Vec<_> = (0u32..)
            .zip(ticks)
            .map(|(i, t)| (i, t, &data[..]))
            .collect();
        let file = hand_pcapng(big, &interfaces, &packets);
        let got: Vec<_> = read(&file).iter().map(|p| p.time.unwrap()).collect();
        let quarter = at(secs, 250_000_000);
        assert_eq!(
            got,
            [
                quarter,
                quarter,
                quarter,
                quarter,
                at(secs, 0),
                quarter,
                at(secs, 0)
            ],
            "big-endian: {big}"
        );
        // Clocks of different resolution are not "backwards" while they agree; the whole-second ones are behind the
        // quarter second before them.
        for p in read(&file) {
            assert!(
                !p.anomalies.time_backwards || [4, 6].contains(&p.interface),
                "interface {}",
                p.interface
            );
        }
    }
}

#[test]
fn the_transport_length_bounds_the_payload_inside_the_ip_length() {
    // RFC 768: the UDP length counts the header and the data; whatever follows within the IP length is not data.
    let mut datagram = udp(68, 67, b"abcd");
    datagram.extend([0xEE; 6]);
    let ip = ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &datagram);
    // RFC 8200: a Payload Length of zero (no jumbogram) bounds the payload to nothing, whatever the frame holds.
    let mut empty = ipv6(59, &[]);
    empty.extend([0xEE; 8]);
    let frames = vec![
        frame(SERVER, CLIENT, &[], 0x0800, &ip),
        frame(SERVER, CLIENT, &[], 0x86DD, &empty),
    ];
    same_everywhere(&frames, |packets| {
        assert_eq!(packets[0].payload, b"abcd");
        assert_eq!(packets[1].payload, b"");
    });
}

#[test]
fn a_tcp_payload_ends_at_the_ip_length_not_at_the_frame_padding() {
    let ip = ipv4(
        6,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &tcp(50_000, 80, 7, 0x18, b"GET"),
    );
    let mut padded = frame(SERVER, CLIENT, &[(0x8100, 1)], 0x0800, &ip);
    padded.resize(64, 0);
    same_everywhere(&[padded], |packets| {
        assert_eq!(packets[0].payload, b"GET");
        assert_eq!(packets[0].tcp().unwrap().sequence, 7);
        assert!(packets[0].anomalies.is_empty());
    });
}

#[test]
fn pcap_in_either_byte_order_and_resolution_gives_the_same_packets_and_times() {
    // The magic number says both the byte order and the unit of the sub-second field (libpcap file format).
    let ip = udp_over_ip(68, 67, b"x");
    let data = frame(SERVER, CLIENT, &[(0x8100, 5)], 0x0800, &ip);
    let time = at(1_700_000_000, 123_456_000);
    let mut seen = Vec::new();
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for resolution in [Resolution::Micros, Resolution::Nanos] {
            let header = Header::new(order, resolution, 65_535, linktype::ETHERNET).unwrap();
            let mut writer = Writer::new(Vec::new(), header).unwrap();
            writer
                .write_record(time, u32::try_from(data.len()).unwrap(), &data)
                .unwrap();
            let file = writer.into_inner();
            let packets = read(&file);
            assert_eq!(packets[0].time, Some(time), "{order:?} {resolution:?}");
            seen.push(packets[0].payload.to_vec());
        }
    }
    assert!(seen.iter().all(|payload| payload == b"x"));
}

#[test]
fn after_an_error_the_iterator_yields_nothing_more() {
    let frames = vec![
        frame(SERVER, CLIENT, &[], 0x0800, &udp_over_ip(68, 67, b"one")),
        frame(SERVER, CLIENT, &[], 0x0800, &udp_over_ip(68, 67, b"two")),
        frame(SERVER, CLIENT, &[], 0x0800, &udp_over_ip(68, 67, b"three")),
    ];
    for file in every_shape(&frames) {
        // Cut inside the last record or block.
        let cut = &file[..file.len() - 3];
        let mut packets = flow::packets(cut).unwrap();
        assert!(packets.next().unwrap().is_ok());
        assert!(packets.next().unwrap().is_ok());
        assert!(packets.next().unwrap().is_err());
        assert!(packets.next().is_none());
        assert!(packets.next().is_none());
    }
}

/// `time_backwards` is judged per interface: a clock on one pcapng interface says nothing about another's, so a
/// packet is backwards only relative to the previous packet on its own interface. Each Interface Description Block
/// states its own `if_tsresol` and `if_tsoffset`, and an Interface ID is unique only inside its section
/// (draft-ietf-opsawg-pcapng-06 4.2, primarysource), so unsynchronised clocks are expected.
#[test]
fn time_runs_backwards_only_against_the_same_interface() {
    let data = frame(
        SERVER,
        CLIENT,
        &[],
        0x0800,
        &ipv4(17, [1; 4], [2; 4], &udp(1, 2, b"x")),
    );
    let build = |order: &[(usize, u64)]| {
        let mut writer = pcapng::Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
        let interfaces = [(); 2].map(|()| writer.interface(linktype::ETHERNET, 0, &[]).unwrap());
        for &(which, second) in order {
            let interface = interfaces[which];
            let ticks = writer.ticks(interface, at(second, 0)).unwrap();
            writer
                .packet(&PacketRecord {
                    interface,
                    ticks,
                    original_len: u32::try_from(data.len()).unwrap(),
                    data: &data,
                    options: &[],
                })
                .unwrap();
        }
        writer.into_inner()
    };
    let backwards = |file: &[u8]| -> Vec<bool> {
        read(file)
            .iter()
            .map(|p| p.anomalies.time_backwards)
            .collect()
    };
    // Interface 1's clock is far behind interface 0's, in both orders of arrival: nothing runs backwards.
    assert_eq!(
        backwards(&build(&[(0, 1000), (1, 10), (0, 1001), (1, 11)])),
        [false; 4]
    );
    assert_eq!(
        backwards(&build(&[(1, 10), (0, 1000), (1, 11), (0, 1001)])),
        [false; 4]
    );
    // Going back on one interface is still reported, whatever the other one is doing.
    assert_eq!(
        backwards(&build(&[(0, 1000), (1, 10), (0, 999), (1, 11), (1, 9)])),
        [false, false, true, false, true]
    );
    // pcap has one clock.
    let pcap = pcap_file(ByteOrder::Little, &[data.clone(), data.clone()]);
    assert_eq!(backwards(&pcap), [false, false]);
}

/// The flow view tells a length beyond a whole frame (`BAD_LENGTH`) from one beyond a cut capture (`TRUNCATED`) as
/// `decode::layers` does, where the file states the original length. RFC 791 3.1: Total Length is the datagram's
/// length, so more than the frame holds is wrong unless the frame was cut.
#[test]
fn the_flow_view_and_decode_layers_agree_on_a_length_beyond_the_data() {
    use pcapkit::decode::{Captured, layers};
    let mut ip = ipv4(17, [1; 4], [2; 4], &udp(1, 2, b"hello"));
    ip[2..4].copy_from_slice(&200u16.to_be_bytes());
    let data = frame(SERVER, CLIENT, &[], 0x0800, &ip);
    let len = u32::try_from(data.len()).unwrap();
    for (original, bad, truncated) in [(len, true, false), (len + 100, false, true)] {
        let header = Header::new(
            ByteOrder::Little,
            Resolution::Micros,
            65_535,
            linktype::ETHERNET,
        )
        .unwrap();
        let mut writer = Writer::new(Vec::new(), header).unwrap();
        writer.write_record(at(1, 0), original, &data).unwrap();
        let file = writer.into_inner();
        let packets = read(&file);
        let flow_flags = packets[0].anomalies.net;
        let mut captured = Captured::new(linktype::ETHERNET, &data);
        captured.original_len = original;
        let layer_flags = layers(captured).anomalies.flags;
        for (name, flags) in [("flow", flow_flags), ("layers", layer_flags)] {
            assert_eq!(flags.contains(Flags::BAD_LENGTH), bad, "{name} {original}");
            assert_eq!(
                flags.contains(Flags::TRUNCATED),
                truncated,
                "{name} {original}"
            );
        }
        // Both places the flow view keeps the flags say the same.
        assert_eq!(packets[0].ip.as_ref().unwrap().flags, flow_flags);
    }
}
