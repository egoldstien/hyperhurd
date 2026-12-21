//! The flow view, port extraction and timestamps (`flow.iter`, `hv.extract.udp`, `hv.extract.tcp`, `ts.convert`,
//! `hostile.ts`).

mod flow_common;

use std::time::Duration;

use flow_common::{BROADCAST, CLIENT, SERVER, discover, frame, ipv4, ipv6, tcp, udp};
use pcapkit::flow::{self, Direction, Error, Format, Packet, PortFilter, Protocol};
use pcapkit::link::MacAddr;
use pcapkit::net::Flags;
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use pcapkit::pcapng::{self, Endian, PacketRecord};
use pcapkit::{LinkType, Timestamp};

fn at(secs: u64, nanos: u32) -> Timestamp {
    Timestamp::new(secs, nanos).unwrap()
}

/// Five frames: a broadcast UDP, a padded tagged UDP reply, a TCP segment, ARP and `ICMPv6`.
fn frames() -> Vec<Vec<u8>> {
    let offer = ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &udp(67, 68, b"offer"));
    let mut offer = frame(CLIENT, SERVER, &[(0x8100, 5)], 0x0800, &offer);
    offer.resize(70, 0);
    let get = ipv4(
        6,
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        &tcp(50_000, 80, 1000, 0x18, b"GET /"),
    );
    vec![
        discover(),
        offer,
        frame(SERVER, CLIENT, &[], 0x0800, &get),
        frame(BROADCAST, CLIENT, &[], 0x0806, &[0; 28]),
        frame(SERVER, CLIENT, &[], 0x86DD, &ipv6(58, &[135, 0, 0, 0])),
    ]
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
    for (second, data) in (10..).zip(frames) {
        let len = u32::try_from(data.len()).unwrap();
        writer.write_record(at(second, 1_000), len, data).unwrap();
    }
    writer.into_inner()
}

fn pcapng_file(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut writer = pcapng::Writer::new(Vec::new(), Endian::Big, &[]).unwrap();
    let interface = writer.interface(linktype::ETHERNET, 0, &[]).unwrap();
    for (second, data) in (10..).zip(frames) {
        let ticks = writer.ticks(interface, at(second, 1_000)).unwrap();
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

fn read(file: &[u8]) -> Vec<Packet<'_>> {
    flow::packets(file).unwrap().map(Result::unwrap).collect()
}

#[test]
fn both_formats_give_the_same_packets() {
    let (pcap, ng) = (pcap_file(&frames()), pcapng_file(&frames()));
    assert_eq!(flow::detect(&pcap), Some(Format::Pcap));
    assert_eq!(flow::detect(&ng), Some(Format::Pcapng));
    assert_eq!(read(&pcap), read(&ng));

    let packets = read(&pcap);
    let lines: Vec<_> = packets
        .iter()
        .map(|p| {
            let end =
                |e: Option<flow::Endpoint>| e.map_or_else(|| "-".to_owned(), |e| e.to_string());
            format!(
                "{} {} {} {}",
                p.index,
                p.protocol,
                end(p.source),
                end(p.destination)
            )
        })
        .collect();
    assert_eq!(
        lines,
        [
            "0 UDP 0.0.0.0:68 255.255.255.255:67",
            "1 UDP 10.0.0.1:67 10.0.0.2:68",
            "2 TCP 10.0.0.2:50000 10.0.0.1:80",
            "3 other - -",
            "4 IP-58 fe80::1 ff02::2",
        ]
    );
    assert_eq!(packets[0].time, Some(at(10, 1_000)));
    assert_eq!(packets[0].payload, b"discover");
    // The frame's padding is not part of the datagram.
    assert_eq!(packets[1].payload, b"offer");
    assert_eq!(packets[2].payload, b"GET /");
    assert_eq!(packets[3].payload, [0; 28]);
    assert_eq!(packets[4].payload, [135, 0, 0, 0]);
    assert!(
        packets.iter().all(|p| p.anomalies.is_empty()),
        "{packets:?}"
    );
}

#[test]
fn a_port_filter_keeps_the_datagrams_and_segments_of_its_ports() {
    let file = pcap_file(&frames());
    let keep = |udp: &[u16], tcp: &[u16]| -> Vec<u64> {
        let filter = PortFilter {
            udp: udp.iter().copied().collect(),
            tcp: tcp.iter().copied().collect(),
        };
        read(&file)
            .iter()
            .filter(|p| filter.matches(p))
            .map(|p| p.index)
            .collect()
    };
    assert_eq!(keep(&[], &[]), [0u64; 0]);
    assert_eq!(keep(&[67], &[]), [0, 1]);
    assert_eq!(keep(&[69], &[]), [0u64; 0]);
    // A UDP port does not select TCP, nor the reverse.
    assert_eq!(keep(&[80], &[67]), [0u64; 0]);
    assert_eq!(keep(&[], &[80]), [2]);
    assert_eq!(keep(&[68], &[50_000]), [0, 1, 2]);
}

#[test]
fn extraction_has_direction_sequence_and_control() {
    let file = pcap_file(&frames());
    let packets = read(&file);
    let client = MacAddr(CLIENT);
    let directions: Vec<_> = packets
        .iter()
        .take(3)
        .map(|p| p.direction(client))
        .collect();
    assert_eq!(
        directions,
        [
            Some(Direction::Sent),
            Some(Direction::Received),
            Some(Direction::Sent)
        ]
    );
    // A broadcast from the client is received by every other machine.
    assert_eq!(
        packets[0].direction(MacAddr(SERVER)),
        Some(Direction::Received)
    );
    assert_eq!(
        packets[1].direction(MacAddr([9; 6])),
        Some(Direction::Other)
    );

    let segment = packets[2].tcp().unwrap();
    assert_eq!((segment.sequence, segment.control.0), (1000, 0x18));
    assert!(packets[2].udp().is_none());
    assert_eq!(packets[0].udp().unwrap().dst_port, 67);
}

#[test]
fn anomalies_are_reported_and_the_iterator_goes_on() {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    let whole = discover();
    let len = u32::try_from(whole.len()).unwrap();
    writer
        .write_record(at(20, 0), len, &whole[..whole.len() - 3])
        .unwrap();
    writer.write_record(at(19, 0), len, &whole[..5]).unwrap();
    writer.write_record(at(19, 0), len, &whole).unwrap();
    let file = writer.into_inner();
    let packets = read(&file);
    assert!(packets[0].anomalies.net.contains(Flags::TRUNCATED));
    assert!(!packets[0].anomalies.time_backwards);
    assert!(packets[1].anomalies.link_error.is_some());
    assert_eq!(packets[1].protocol, Protocol::Other);
    assert!(packets[1].anomalies.time_backwards);
    // Still behind the latest time seen.
    assert!(packets[2].anomalies.time_backwards);
    assert!(
        packets[2]
            .anomalies
            .to_string()
            .contains("time runs backwards")
    );
}

#[test]
fn another_link_type_is_reported_not_decoded() {
    let header = Header::new(ByteOrder::Little, Resolution::Micros, 65_535, LinkType(101)).unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    writer.write_record(at(0, 0), 3, b"abc").unwrap();
    let file = writer.into_inner();
    let packet = read(&file)[0];
    assert_eq!(
        (packet.protocol, packet.payload),
        (Protocol::Other, &b"abc"[..])
    );
    assert_eq!(packet.direction(MacAddr(CLIENT)), None);
}

#[test]
fn hostile_input_is_an_error_or_a_shorter_reading() {
    assert_eq!(flow::packets(b"").unwrap_err(), Error::Unrecognised);
    assert_eq!(flow::packets(b"GIF89a").unwrap_err(), Error::Unrecognised);
    for file in [pcap_file(&frames()), pcapng_file(&frames())] {
        for end in 0..file.len() {
            if let Ok(packets) = flow::packets(&file[..end]) {
                assert!(packets.take(100).count() <= 6);
            }
        }
        for at in 0..file.len() {
            for value in [0, 0x7F, 0xFF] {
                let mut mutated = file.clone();
                mutated[at] = value;
                for lenient in [false, true] {
                    let opened = if lenient {
                        flow::packets_lenient(&mutated)
                    } else {
                        flow::packets(&mutated)
                    };
                    if let Ok(packets) = opened {
                        assert!(packets.take(100).count() < 100);
                    }
                    let _ = flow::convert(&mutated);
                }
            }
        }
    }
}

#[test]
fn timestamps_convert_with_checked_arithmetic() {
    let time = at(3, 1_999);
    assert_eq!(time.checked_nanos(), Some(3_000_001_999));
    // Cut off, not rounded to nearest.
    assert_eq!(time.checked_micros(), Some(3_000_001));
    assert_eq!(
        at(5, 1).checked_duration_since(at(3, 2)),
        Some(Duration::new(1, 999_999_999))
    );
    assert_eq!(time.checked_duration_since(time), Some(Duration::ZERO));
    assert_eq!(at(3, 0).checked_duration_since(at(3, 1)), None);

    let limit = at(18_446_744_073, 709_551_615);
    assert_eq!(limit.checked_nanos(), Some(u64::MAX));
    assert_eq!(at(18_446_744_073, 709_551_616).checked_nanos(), None);
    assert_eq!(at(u64::MAX, 0).checked_nanos(), None);
    assert_eq!(at(u64::MAX, 0).checked_micros(), None);
    assert_eq!(
        at(u64::MAX, 999_999_999).checked_duration_since(at(0, 0)),
        Some(Duration::new(u64::MAX, 999_999_999))
    );
    let malformed = Timestamp {
        secs: 1,
        nanos: u32::MAX,
    };
    assert_eq!(malformed.checked_nanos(), None);
    assert_eq!(malformed.checked_micros(), None);
    assert_eq!(malformed.checked_duration_since(at(0, 0)), None);
    assert_eq!(at(9, 0).checked_duration_since(malformed), None);
}

#[test]
fn a_subsecond_value_out_of_range_is_a_bad_timestamp_and_not_a_cut_packet() {
    let file = pcap_file(&[discover(), discover()]);
    let mut bad = file.clone();
    // The first record header follows the 24 octet file header: seconds, then microseconds.
    bad[28..32].copy_from_slice(&1_000_000u32.to_le_bytes());
    assert!(flow::packets(&bad).unwrap().next().unwrap().is_err());
    let packets: Vec<_> = flow::packets_lenient(&bad)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(packets[0].time, None);
    assert!(packets[0].anomalies.bad_timestamp);
    assert!(!packets[0].anomalies.cut_short);
    assert!(packets[0].anomalies.to_string().contains("bad timestamp"));
    assert!(!packets[1].anomalies.bad_timestamp);
}
