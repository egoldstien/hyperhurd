//! The flow view sets the frame check sequence apart, so it is never read as data. Where the length comes from: the
//! pcap file header, else `epb_flags`, else the interface's `if_fcslen`.

mod flow_common;

use flow_common::{CLIENT, SERVER, frame, ipv4, udp};
use pcapkit::decode::{Captured, layers};
use pcapkit::flow::{self, Packet};
use pcapkit::pcap::{self, ByteOrder, Resolution, linktype};
use pcapkit::pcapng::{self, Endian, PacketRecord, RawOption};
use pcapkit::{LinkType, Timestamp};

const FCS: [u8; 4] = [0xF1, 0xF2, 0xF3, 0xF4];
/// A type with no decoder, so the payload is the data of the frame.
const OTHER: u16 = 0x88B5;

fn with_fcs(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = frame(SERVER, CLIENT, &[], kind, data);
    out.extend(FCS);
    out
}

/// A pcap file whose header states two 16-bit words of frame check sequence.
fn pcap_file(records: &[(&[u8], u32)]) -> Vec<u8> {
    let mut header = pcap::Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    header.link_info |= 0x2400_0000;
    let mut writer = pcap::Writer::new(Vec::new(), header).unwrap();
    for &(data, original_len) in records {
        let time = Timestamp::new(1, 0).unwrap();
        writer.write_record(time, original_len, data).unwrap();
    }
    writer.into_inner()
}

fn one(data: &[u8]) -> Vec<u8> {
    pcap_file(&[(data, u32::try_from(data.len()).unwrap())])
}

fn read(file: &[u8]) -> Vec<Packet<'_>> {
    flow::packets(file).unwrap().map(Result::unwrap).collect()
}

#[test]
fn a_payload_that_is_not_ip_ends_before_the_frame_check_sequence() {
    let data = with_fcs(OTHER, b"abc");
    let file = one(&data);
    let packet = read(&file)[0];
    assert_eq!(packet.payload, b"abc");
    assert_eq!(packet.fcs, Some(&FCS[..]));
    assert_eq!(packet.data, data);
    assert!(packet.anomalies.is_empty());

    // Another link type: the sequence comes off the whole packet.
    let mut header =
        pcap::Header::new(ByteOrder::Big, Resolution::Micros, 65_535, LinkType(147)).unwrap();
    header.link_info |= 0x2400_0000;
    let mut writer = pcap::Writer::new(Vec::new(), header).unwrap();
    let time = Timestamp::new(1, 0).unwrap();
    // Whole, then one octet short.
    writer.write_record(time, 7, &data[14..]).unwrap();
    writer.write_record(time, 8, &data[14..]).unwrap();
    let file = writer.into_inner();
    let packets = read(&file);
    assert_eq!(packets[0].payload, b"abc");
    assert_eq!(packets[0].fcs, Some(&FCS[..]));
    assert_eq!(packets[1].fcs, Some(&FCS[1..]));
}

#[test]
fn an_overrunning_ip_length_does_not_read_the_frame_check_sequence() {
    // Total length and UDP Length both claim four octets more than the frame holds.
    let mut ip = ipv4(17, [192, 0, 2, 1], [192, 0, 2, 2], &udp(1, 2, b"hi"));
    ip[3] += 4;
    ip[25] += 4;
    let data = with_fcs(0x0800, &ip);
    let file = one(&data);
    let packet = read(&file)[0];
    assert_eq!(packet.payload, b"hi");
    assert_eq!(packet.udp().unwrap().payload, b"hi");
    assert_eq!(packet.fcs, Some(&FCS[..]));

    let mut captured = Captured::new(linktype::ETHERNET, &data);
    captured.fcs_len = 4;
    assert_eq!(layers(captured).payload, packet.payload);
}

#[test]
fn a_cut_packet_loses_the_frame_check_sequence_first_and_a_long_one_is_flagged() {
    let data = with_fcs(OTHER, b"abc");
    let whole = u32::try_from(data.len()).unwrap();
    let tiny = frame(SERVER, CLIENT, &[], OTHER, b"a");
    let file = pcap_file(&[(&data[..data.len() - 1], whole), (&tiny, 15)]);
    let packets = read(&file);
    assert_eq!(packets[0].payload, b"abc");
    assert_eq!(packets[0].fcs, Some(&FCS[..3]));
    assert!(!packets[0].anomalies.fcs_overrun);
    assert_eq!(packets[1].payload, b"");
    assert_eq!(packets[1].fcs, Some(&b"a"[..]));
    assert!(packets[1].anomalies.fcs_overrun);
    assert_eq!(
        packets[1].anomalies.to_string(),
        "frame check sequence longer than the frame"
    );
}

#[test]
fn pcapng_states_the_length_per_section_interface_and_packet() {
    let data = with_fcs(OTHER, b"abcdef");
    let if_fcslen = [RawOption {
        code: pcapng::OPT_IF_FCSLEN,
        value: &[4],
    }];
    // Bits 5 to 8 of `epb_flags`: two octets.
    let flags = (2u32 << 5).to_le_bytes();
    let epb_flags = [RawOption {
        code: pcapng::OPT_EPB_FLAGS,
        value: &flags,
    }];
    let packet = |interface, options| PacketRecord {
        interface,
        ticks: 0,
        original_len: u32::try_from(data.len()).unwrap(),
        data: &data,
        options,
    };
    let mut writer = pcapng::Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
    let with = writer.interface(linktype::ETHERNET, 0, &if_fcslen).unwrap();
    let without = writer.interface(linktype::ETHERNET, 0, &[]).unwrap();
    writer.packet(&packet(with, &[])).unwrap();
    writer.packet(&packet(without, &[])).unwrap();
    writer.packet(&packet(with, &epb_flags)).unwrap();
    writer.packet(&packet(without, &epb_flags)).unwrap();
    // The same id in a new section knows nothing of the first one.
    writer.section(Endian::Little, &[]).unwrap();
    let again = writer.interface(linktype::ETHERNET, 0, &[]).unwrap();
    writer.packet(&packet(again, &[])).unwrap();
    let file = writer.into_inner();

    let lengths: Vec<_> = read(&file)
        .iter()
        .map(|p| (p.fcs.map_or(0, <[u8]>::len), p.payload.len()))
        .collect();
    assert_eq!(lengths, [(4, 6), (0, 10), (2, 8), (2, 8), (0, 10)]);
}
