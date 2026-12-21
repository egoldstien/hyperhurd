//! The library example of `README.md`: the code here is compiled from the file the README's block is checked
//! against, and run over a capture with a matching packet and over input that is not a capture.

mod flow_common;
mod readme_code;

use pcapkit::Timestamp;
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use readme_code::dhcp_packets;

fn capture(frames: &[Vec<u8>]) -> Vec<u8> {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for data in frames {
        let original = u32::try_from(data.len()).unwrap();
        let time = Timestamp::new(10, 0).unwrap();
        writer.write_record(time, original, data).unwrap();
    }
    writer.into_inner()
}

#[test]
fn the_example_reads_a_capture() {
    let file = capture(&[flow_common::discover()]);
    assert!(dhcp_packets(&file).is_ok());
}

#[test]
fn the_example_reports_input_that_is_not_a_capture() {
    assert!(dhcp_packets(b"not a capture file at all").is_err());
}

#[test]
fn the_example_reports_a_damaged_capture() {
    let mut file = capture(&[flow_common::discover()]);
    // The captured length of the first record, as the record header states it, runs past the end of the file.
    file[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(dhcp_packets(&file).is_err());
}

#[test]
fn the_documented_example_is_the_tested_one() {
    let document = include_str!("../../../README.md").replace("\r\n", "\n");
    let code = include_str!("readme_code/mod.rs").replace("\r\n", "\n");
    let block = document
        .split_once("```rust\n")
        .and_then(|(_, rest)| rest.split_once("```\n"))
        .map(|(block, _)| block);
    assert_eq!(block, Some(code.as_str()));
}
