//! The TCP concatenation helper of `docs/capturing.md` (`hv.extract.tcp`): the code here is compiled from the file
//! the document's block is checked against. Sequence numbers are modulo 2^32 and SYN takes the first one (RFC 9293
//! 3.4).

mod flow_common;
mod tcp_stream;

use flow_common::{CLIENT, SERVER, frame, ipv4, tcp};
use pcapkit::Timestamp;
use pcapkit::flow::Endpoint;
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use tcp_stream::stream;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

fn end(last: u8, port: u16) -> Endpoint {
    Endpoint {
        address: [10, 0, 0, last].into(),
        port: Some(port),
    }
}

/// The frame of one segment from the client to the server.
fn segment(sequence: u32, control: u8, payload: &[u8]) -> Vec<u8> {
    let tcp = tcp(50_000, 80, sequence, control, payload);
    let ip = ipv4(6, [10, 0, 0, 2], [10, 0, 0, 1], &tcp);
    frame(SERVER, CLIENT, &[], 0x0800, &ip)
}

/// Runs the helper over a capture of `frames`, the last one cut short by `cut` octets.
fn run_cut(frames: &[Vec<u8>], cut: usize) -> (Vec<u8>, bool) {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for (index, data) in frames.iter().enumerate() {
        let kept = data.len() - if index + 1 == frames.len() { cut } else { 0 };
        let time = Timestamp::new(10, 0).unwrap();
        let original = u32::try_from(data.len()).unwrap();
        writer.write_record(time, original, &data[..kept]).unwrap();
    }
    stream(&writer.into_inner(), end(2, 50_000), end(1, 80)).unwrap()
}

fn run(frames: &[Vec<u8>]) -> (Vec<u8>, bool) {
    run_cut(frames, 0)
}

#[test]
fn contiguous_segments_of_one_direction_are_joined() {
    let reply = tcp(80, 50_000, 900, ACK, b"reply");
    let reply = ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &reply);
    let frames = [
        segment(99, SYN, b""),
        segment(100, ACK, b""),
        frame(CLIENT, SERVER, &[], 0x0800, &reply),
        segment(100, ACK, b"GET / "),
        segment(106, ACK, b"HTTP/1.1"),
    ];
    assert_eq!(run(&frames), (b"GET / HTTP/1.1".to_vec(), false));
}

#[test]
fn a_gap_ends_the_bytes_and_is_reported() {
    let mut frames = vec![
        segment(100, ACK, b"one"),
        segment(106, ACK, b"three"),
        segment(111, ACK, b"four"),
    ];
    assert_eq!(run(&frames), (b"one".to_vec(), true));
    // The missing segment arrives late: it is taken, and what was skipped must be sent again.
    frames.push(segment(103, ACK, b"two"));
    assert_eq!(run(&frames), (b"onetwo".to_vec(), true));
    frames.push(segment(106, ACK, b"three"));
    frames.push(segment(111, ACK, b"four"));
    assert_eq!(run(&frames), (b"onetwothreefour".to_vec(), false));
}

#[test]
fn retransmitted_octets_are_taken_once() {
    let frames = [
        segment(100, ACK, b"abc"),
        segment(100, ACK, b"abc"),
        segment(103, ACK, b"def"),
        // Overlaps what was taken and carries two new octets.
        segment(101, ACK, b"bcdefgh"),
        segment(100, ACK, b"ab"),
        segment(108, ACK, b"ij"),
    ];
    assert_eq!(run(&frames), (b"abcdefghij".to_vec(), false));
}

#[test]
fn sequence_numbers_wrap() {
    let frames = [
        segment(u32::MAX - 3, SYN, b""),
        segment(u32::MAX - 2, ACK, b"ab"),
        // Spans the wrap: its last octet has sequence number 0.
        segment(u32::MAX, ACK, b"cd"),
        segment(u32::MAX - 2, ACK, b"ab"),
        segment(1, ACK, b"ef"),
    ];
    assert_eq!(run(&frames), (b"abcdef".to_vec(), false));
    let holed = [segment(u32::MAX - 1, ACK, b"a"), segment(2, ACK, b"z")];
    assert_eq!(run(&holed), (b"a".to_vec(), true));
}

#[test]
fn a_segment_cut_by_the_capture_is_reported() {
    let frames = [segment(100, ACK, b"abc"), segment(103, ACK, b"defgh")];
    assert_eq!(run_cut(&frames, 2), (b"abcdef".to_vec(), true));
}

#[test]
fn a_fragmented_segment_is_reported() {
    let mut first = segment(100, ACK, b"abcd");
    // More fragments, offset 0: the IPv4 flags octet follows the 14 of the Ethernet header by 6 (RFC 791 3.1).
    first[20] = 0x20;
    assert_eq!(run(&[first]), (b"abcd".to_vec(), true));
}

#[test]
fn the_documented_helper_is_the_tested_one() {
    let document = include_str!("../../../docs/capturing.md").replace("\r\n", "\n");
    let code = include_str!("tcp_stream/mod.rs").replace("\r\n", "\n");
    let block = document
        .split_once("```rust\n")
        .and_then(|(_, rest)| rest.split_once("```\n"))
        .map(|(block, _)| block);
    assert_eq!(block, Some(code.as_str()));
}
