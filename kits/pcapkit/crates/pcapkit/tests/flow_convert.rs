//! Conversion between pcap and pcapng (`pcap.roundtrip`, `ng.roundtrip`) and lying captured lengths in pcapng
//! (`hostile.caplen`).

mod pcapng_common;

use pcapkit::flow::{self, ConvertError, Format};
use pcapkit::pcap::{ByteOrder, Header, Reader, Resolution, Writer, linktype};
use pcapkit::pcapng::{self, PacketRecord, RawOption};
use pcapkit::{LinkType, Timestamp};
use pcapng_common::{
    BOTH, END, Endian, ErrorKind, Feeder, block, epb, epb_body, idb, opt, pad, shb, spb,
};

type Contents = Vec<(Option<Timestamp>, u32, Vec<u8>)>;

fn contents(file: &[u8]) -> (LinkType, Contents) {
    let packets: Vec<_> = flow::packets(file).unwrap().map(Result::unwrap).collect();
    let link = packets[0].link_type;
    let contents = packets
        .iter()
        .map(|p| (p.time, p.original_len, p.data.to_vec()))
        .collect();
    (link, contents)
}

fn pcap_file(order: ByteOrder, resolution: Resolution, nanos: u32) -> Vec<u8> {
    let header = Header::new(order, resolution, 100, linktype::ETHERNET).unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for (secs, data) in [
        (1u64, &b"abc"[..]),
        (u64::from(u32::MAX), b""),
        (7, b"defgh"),
    ] {
        let time = Timestamp::new(secs, nanos).unwrap();
        writer.write_record(time, 60, data).unwrap();
    }
    writer.into_inner()
}

#[test]
fn pcap_to_pcapng_and_back_gives_the_same_file() {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for (resolution, nanos) in [(Resolution::Micros, 5_000), (Resolution::Nanos, 5_001)] {
            let original = pcap_file(order, resolution, nanos);
            let there = flow::convert(&original).unwrap();
            assert_eq!((there.format, there.packets), (Format::Pcapng, 3));
            assert_eq!(contents(&there.bytes), contents(&original));
            let back = flow::convert(&there.bytes).unwrap();
            assert_eq!((back.format, back.packets), (Format::Pcap, 3));
            assert_eq!(back.bytes, original);
            assert_eq!(back.losses, flow::Losses::default());
        }
    }
}

#[test]
fn what_pcap_cannot_hold_is_counted() {
    for e in BOTH {
        let comment = [opt(e, 1, b"hi"), END.to_vec()].concat();
        let file = [
            shb(e),
            idb(e, 1, 0, &[opt(e, 2, b"eth0"), END.to_vec()].concat()),
            idb(e, 1, 9, &[opt(e, 9, &[9]), END.to_vec()].concat()),
            epb(e, 0, 1_000_001, b"a", &comment),
            block(e, 0x0BAD, &[0; 4]),
            epb(e, 1, 2_000_000_001, b"b", &[]),
        ]
        .concat();
        let got = flow::convert(&file).unwrap();
        assert_eq!(
            got.losses,
            flow::Losses {
                options: 2,
                blocks: 1,
                interfaces_merged: true,
                interfaces_dropped: 0,
                drop_counts: 0,
                timestamps_rounded: false,
                fcs_length: false,
            }
        );
        let header = *Reader::new(&got.bytes).unwrap().header();
        assert_eq!(header.resolution, Resolution::Nanos);
        // One interface has no limit, so the crate's cap is stated.
        assert_eq!(header.snaplen, pcapkit::pcap::MAX_RECORD_LEN);
        assert_eq!(contents(&got.bytes).1, contents(&file).1);
    }
}

#[test]
fn a_binary_resolution_finer_than_nanoseconds_is_reported_as_rounded() {
    let mut writer = pcapng::Writer::new(Vec::new(), pcapng::Endian::Little, &[]).unwrap();
    let resolution = [RawOption {
        code: pcapng::OPT_IF_TSRESOL,
        value: &[0x80 | 0x28],
    }];
    let interface = writer
        .interface(linktype::ETHERNET, 0, &resolution)
        .unwrap();
    writer
        .packet(&PacketRecord {
            interface,
            ticks: (1 << 40) + 1,
            original_len: 0,
            data: b"",
            options: &[],
        })
        .unwrap();
    assert!(
        flow::convert(&writer.into_inner())
            .unwrap()
            .losses
            .timestamps_rounded
    );
}

#[test]
fn what_cannot_become_pcap_is_refused() {
    let e = Endian::Little;
    let mixed = [
        shb(e),
        idb(e, 1, 0, &[]),
        idb(e, 101, 0, &[]),
        epb(e, 0, 0, b"a", &[]),
        epb(e, 1, 0, b"b", &[]),
    ]
    .concat();
    assert!(matches!(
        flow::convert(&mixed),
        Err(ConvertError::MixedLinkTypes(LinkType(1), LinkType(101)))
    ));
    let simple = [shb(e), idb(e, 1, 0, &[]), spb(e, 1, b"a")].concat();
    assert!(matches!(
        flow::convert(&simple),
        Err(ConvertError::NoTimestamp)
    ));
    assert!(matches!(
        flow::convert(&shb(e)),
        Err(ConvertError::NoInterface)
    ));
    let late = [shb(e), idb(e, 1, 0, &[]), epb(e, 0, u64::MAX, b"a", &[])].concat();
    assert!(matches!(
        flow::convert(&late),
        Err(ConvertError::WritePcap(_))
    ));
    let empty = [shb(e), idb(e, 101, 5, &[])].concat();
    let got = flow::convert(&empty).unwrap();
    assert_eq!(
        Reader::new(&got.bytes).unwrap().header().link_type(),
        LinkType(101)
    );
}

/// An Enhanced Packet Block of five octets with the original length given, on an interface with `snaplen`.
fn lying(e: Endian, snaplen: u32, original: u32) -> Vec<u8> {
    let body = epb_body(e, 0, 0, 5, original, &pad(b"abcde".to_vec()));
    [shb(e), idb(e, 1, snaplen, &[]), block(e, 6, &body)].concat()
}

#[test]
fn a_captured_length_above_the_original_or_the_snaplen_is_an_error_or_a_flag() {
    for e in BOTH {
        for (snaplen, original, kind, flags) in [
            (
                0,
                4,
                ErrorKind::CapturedExceedsOriginal {
                    captured: 5,
                    original: 4,
                },
                (true, false),
            ),
            (
                4,
                9,
                ErrorKind::CapturedExceedsSnapLen {
                    captured: 5,
                    snaplen: 4,
                },
                (false, true),
            ),
        ] {
            let file = lying(e, snaplen, original);
            let strict: Result<Vec<_>, _> = pcapng::Reader::new(&file).collect();
            assert_eq!(strict.unwrap_err().kind, kind);
            let mut feeder = Feeder::new();
            feeder.push(&file);
            assert_eq!(feeder.finish().unwrap_err().kind, kind);
            assert!(flow::packets(&file).unwrap().any(|p| p.is_err()));
            assert!(flow::convert(&file).is_err());

            let packets: Vec<_> = flow::packets_lenient(&file)
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let anomalies = packets[0].anomalies;
            assert_eq!(
                (anomalies.exceeds_original, anomalies.exceeds_snaplen),
                flags
            );
            assert_eq!(packets[0].data, b"abcde");

            let mut feeder = Feeder::new().strictness(false);
            feeder.push(&file);
            assert!(feeder.finish().is_ok());
        }
        // Equal lengths are what a whole packet has.
        assert!(pcapng::Reader::new(&lying(e, 5, 5)).all(|b| b.is_ok()));
    }
}

#[test]
fn the_largest_snapshot_length_of_the_interfaces_used_is_kept() {
    let e = Endian::Little;
    // The interface used last has the smaller one.
    let file = [
        shb(e),
        idb(e, 1, 200, &[]),
        idb(e, 1, 100, &[]),
        epb(e, 0, 1_000_000, b"a", &[]),
        epb(e, 1, 2_000_000, b"b", &[]),
    ]
    .concat();
    let got = flow::convert(&file).unwrap();
    assert_eq!(Reader::new(&got.bytes).unwrap().header().snaplen, 200);
}
