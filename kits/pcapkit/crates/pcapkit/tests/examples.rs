//! The programs under `examples/`: their logic is compiled from the example files themselves and run over generated
//! captures, so that an example cannot stop working without this suite failing.

mod flow_common;

#[allow(dead_code, reason = "each example's `main` is unused here")]
#[path = "../examples/convert.rs"]
mod convert;
#[allow(dead_code, reason = "each example's `main` is unused here")]
#[path = "../examples/dhcp_extract.rs"]
mod dhcp_extract;
#[allow(dead_code, reason = "each example's `main` is unused here")]
#[path = "../examples/tcp_follow.rs"]
mod tcp_follow;

use flow_common::{BROADCAST, CLIENT, SERVER, frame, ipv4, tcp, udp};
use pcapkit::Timestamp;
use pcapkit::flow::{self, Direction, Endpoint, Format};
use pcapkit::link::MacAddr;
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use std::path::PathBuf;

fn capture(frames: &[Vec<u8>]) -> Vec<u8> {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for (i, data) in frames.iter().enumerate() {
        let time = Timestamp::new(10 + u64::try_from(i).unwrap(), 5_000).unwrap();
        let original = u32::try_from(data.len()).unwrap();
        writer.write_record(time, original, data).unwrap();
    }
    writer.into_inner()
}

fn dhcp_frames() -> Vec<Vec<u8>> {
    let discover = ipv4(17, [0; 4], [255; 4], &udp(68, 67, b"discover"));
    let offer = ipv4(17, [10, 0, 0, 1], [255; 4], &udp(67, 68, b"offer"));
    let other = ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &udp(53, 5353, b"dns"));
    vec![
        frame(BROADCAST, CLIENT, &[], 0x0800, &discover),
        frame(BROADCAST, SERVER, &[], 0x0800, &other),
        frame(BROADCAST, SERVER, &[], 0x0800, &offer),
    ]
}

fn end(last: u8, port: u16) -> Endpoint {
    Endpoint {
        address: [10, 0, 0, last].into(),
        port: Some(port),
    }
}

fn segment(sequence: u32, control: u8, payload: &[u8]) -> Vec<u8> {
    let tcp = tcp(50_000, 80, sequence, control, payload);
    frame(
        SERVER,
        CLIENT,
        &[],
        0x0800,
        &ipv4(6, [10, 0, 0, 2], [10, 0, 0, 1], &tcp),
    )
}

/// A path in the temporary directory that no other test of this run uses.
fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("pcapkit-examples-{}-{name}", std::process::id()))
}

#[test]
fn dhcp_extract_counts_and_lists_the_datagrams() {
    let file = capture(&dhcp_frames());
    let report = dhcp_extract::extract(&file, Some(MacAddr(CLIENT)), 10).unwrap();
    assert_eq!((report.packets, report.to_67, report.to_68), (3, 1, 1));
    assert_eq!(report.first.len(), 2);
    assert_eq!(report.first[0].direction, Some(Direction::Sent));
    assert_eq!(report.first[1].direction, Some(Direction::Received));
    assert_eq!(report.first[0].time, Timestamp::new(10, 5_000));
    // The count limits the list and not the totals.
    let report = dhcp_extract::extract(&file, None, 1).unwrap();
    assert_eq!((report.first.len(), report.to_68), (1, 1));
    assert_eq!(report.first[0].direction, None);
    let text = dhcp_extract::render(&report);
    assert!(text.starts_with("3 packets, 1 to port 67, 1 to port 68\n"));
    assert!(text.contains("#0 10.000005000 - 0.0.0.0:68 -> 255.255.255.255:67 8 bytes"));
}

#[test]
fn dhcp_extract_reads_pcapng_too() {
    let ng = flow::convert(&capture(&dhcp_frames())).unwrap().bytes;
    let report = dhcp_extract::extract(&ng, None, 5).unwrap();
    assert_eq!((report.to_67, report.to_68), (1, 1));
}

#[test]
fn dhcp_extract_reports_bad_input_without_panicking() {
    assert!(dhcp_extract::extract(b"not a capture", None, 5).is_err());
    let mut file = capture(&dhcp_frames());
    file[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(dhcp_extract::extract(&file, None, 5).is_err());
    let missing = scratch("missing.pcap").to_string_lossy().into_owned();
    assert!(dhcp_extract::run(&[missing]).is_err());
    for bad in [&[][..], &["a", "b"], &["a", "--mac", "xyz"], &["a", "-n"]] {
        let args: Vec<String> = bad.iter().map(|s| (*s).to_owned()).collect();
        assert!(dhcp_extract::run(&args).is_err(), "{bad:?}");
    }
    assert_eq!(
        dhcp_extract::parse_mac("02-00-00-00-00-01"),
        Some(MacAddr(CLIENT))
    );
    assert_eq!(
        dhcp_extract::parse_mac("02:00:00:00:00:01"),
        Some(MacAddr(CLIENT))
    );
    assert_eq!(dhcp_extract::parse_mac("02-00-00-00-00"), None);
    assert_eq!(dhcp_extract::parse_mac("02-00-00-00-00-01-02"), None);
}

#[test]
fn dhcp_extract_runs_from_a_path() {
    let path = scratch("dhcp.pcap");
    std::fs::write(&path, capture(&dhcp_frames())).unwrap();
    let args = [
        path.to_string_lossy().into_owned(),
        "--mac".into(),
        "02-00-00-00-00-01".into(),
        "-n".into(),
        "1".into(),
    ];
    let text = dhcp_extract::run(&args);
    std::fs::remove_file(&path).unwrap();
    let text = text.unwrap();
    assert!(text.contains(" sent 0.0.0.0:68"), "{text}");
}

#[test]
fn tcp_follow_joins_contiguous_payloads_and_reports_a_gap() {
    let (from, to) = (end(2, 50_000), end(1, 80));
    let whole = capture(&[
        segment(99, 0x02, b""),
        segment(100, 0x10, b"GET / "),
        segment(106, 0x10, b"HTTP"),
    ]);
    let stream = tcp_follow::follow(&whole, from, to).unwrap();
    assert_eq!(stream.bytes, b"GET / HTTP");
    assert!(stream.gaps.is_empty() && !stream.cut);
    assert!(tcp_follow::render(&stream).ends_with("complete\n"));

    let holed = capture(&[
        segment(100, 0x10, b"one"),
        segment(106, 0x10, b"three"),
        segment(111, 0x10, b"four"),
    ]);
    let stream = tcp_follow::follow(&holed, from, to).unwrap();
    assert_eq!(stream.bytes, b"one");
    assert_eq!(
        stream.gaps,
        [tcp_follow::Gap {
            sequence: 103,
            missing: 3
        }]
    );
    assert!(tcp_follow::render(&stream).contains("gap: 3 octets missing at sequence 103"));

    // The hole is filled by a late segment, and the later ones are not taken twice.
    let healed = capture(&[
        segment(100, 0x10, b"one"),
        segment(106, 0x10, b"three"),
        segment(103, 0x10, b"two"),
        segment(106, 0x10, b"three"),
    ]);
    let stream = tcp_follow::follow(&healed, from, to).unwrap();
    assert_eq!(stream.bytes, b"onetwothree");
    assert_eq!(stream.gaps, []);

    // Other direction and other flows contribute nothing.
    let reverse = tcp_follow::follow(&holed, to, from).unwrap();
    assert_eq!(reverse.bytes, b"");
}

#[test]
fn tcp_follow_reports_bad_input_without_panicking() {
    assert!(tcp_follow::follow(b"junk", end(2, 1), end(1, 2)).is_err());
    let missing = scratch("missing.pcap").to_string_lossy().into_owned();
    let args = [missing, "10.0.0.2:50000".into(), "10.0.0.1:80".into()];
    assert!(tcp_follow::run(&args).is_err());
    let args = ["x".to_owned(), "nonsense".into(), "10.0.0.1:80".into()];
    assert!(tcp_follow::run(&args).is_err());
    assert!(tcp_follow::run(&[]).is_err());
}

#[test]
fn tcp_follow_writes_the_bytes_out() {
    let (input, output) = (scratch("follow.pcap"), scratch("follow.bin"));
    std::fs::write(&input, capture(&[segment(100, 0x10, b"body")])).unwrap();
    let args = [
        input.to_string_lossy().into_owned(),
        "10.0.0.2:50000".into(),
        "10.0.0.1:80".into(),
        "--out".into(),
        output.to_string_lossy().into_owned(),
    ];
    let text = tcp_follow::run(&args);
    let written = std::fs::read(&output);
    std::fs::remove_file(&input).unwrap();
    let _ = std::fs::remove_file(&output);
    assert!(text.unwrap().starts_with("4 bytes"));
    assert_eq!(written.unwrap(), b"body");
}

#[test]
fn convert_prints_its_losses() {
    let pcap = capture(&dhcp_frames());
    let ng = convert::convert(&pcap).unwrap();
    assert_eq!((ng.format, ng.packets), (Format::Pcapng, 3));
    assert!(convert::render(&ng).contains("nothing lost"));
    // pcapng with two interfaces, one of which has no packets, cannot become pcap whole.
    let ng2 = {
        use pcapkit::pcapng::{Endian, PacketRecord, Writer};
        let mut w = Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
        let a = w.interface(linktype::ETHERNET, 65_535, &[]).unwrap();
        w.interface(linktype::ETHERNET, 65_535, &[]).unwrap();
        let data = dhcp_frames().remove(0);
        let ticks = w.ticks(a, Timestamp::new(1, 0).unwrap()).unwrap();
        let record = PacketRecord {
            interface: a,
            ticks,
            original_len: u32::try_from(data.len()).unwrap(),
            data: &data,
            options: &[],
        };
        w.packet(&record).unwrap();
        w.into_inner()
    };
    let back = convert::convert(&ng2).unwrap();
    assert_eq!(back.format, Format::Pcap);
    assert_eq!(back.losses.interfaces_dropped, 1);
    assert!(convert::render(&back).contains("lost: 1 interface(s) without packets"));
}

#[test]
fn convert_refuses_bad_input_and_an_existing_output() {
    assert!(convert::convert(b"junk").is_err());
    assert!(convert::run(&[]).is_err());
    let (input, output) = (scratch("conv-in.pcap"), scratch("conv-out.pcapng"));
    std::fs::write(&input, capture(&dhcp_frames())).unwrap();
    let args = [
        input.to_string_lossy().into_owned(),
        output.to_string_lossy().into_owned(),
    ];
    let first = convert::run(&args);
    let written = std::fs::read(&output);
    let second = convert::run(&args);
    std::fs::remove_file(&input).unwrap();
    let _ = std::fs::remove_file(&output);
    assert!(first.unwrap().starts_with("wrote 3 packets as pcapng"));
    assert_eq!(flow::detect(&written.unwrap()), Some(Format::Pcapng));
    assert!(second.is_err(), "an existing output is not overwritten");
}
