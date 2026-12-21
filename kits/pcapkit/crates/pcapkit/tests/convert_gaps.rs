//! What conversion drops is counted (`ng.roundtrip`), and a pcap record at the cap converts (`pcap.roundtrip`).

mod pcapng_common;

use pcapkit::Timestamp;
use pcapkit::flow::{self, Losses};
use pcapkit::pcap::{ByteOrder, Header, MAX_RECORD_LEN, Reader, Resolution, Writer, linktype};
use pcapng_common::{BOTH, END, epb, idb, opt, shb};

#[test]
fn interfaces_without_packets_are_counted() {
    for e in BOTH {
        let name = [opt(e, 2, b"idle"), END.to_vec()].concat();
        // An idle interface of another link type, one of the same, and one in a second section.
        let file = [
            shb(e),
            idb(e, 1, 0, &[]),
            idb(e, 101, 0, &name),
            idb(e, 1, 0, &[]),
            epb(e, 0, 0, b"a", &[]),
            shb(e),
            idb(e, 1, 0, &[]),
        ]
        .concat();
        let got = flow::convert(&file).unwrap();
        assert_eq!(got.losses.interfaces_dropped, 3);
        assert!(!got.losses.interfaces_merged);
        assert_eq!(Reader::new(&got.bytes).unwrap().header().link_type().0, 1);
    }
}

#[test]
fn with_no_packets_the_first_interface_is_kept_and_the_others_counted() {
    for e in BOTH {
        let one = [shb(e), idb(e, 101, 0, &[])].concat();
        assert_eq!(flow::convert(&one).unwrap().losses, Losses::default());
        let two = [shb(e), idb(e, 101, 0, &[]), idb(e, 1, 0, &[])].concat();
        let got = flow::convert(&two).unwrap();
        assert_eq!(got.losses.interfaces_dropped, 1);
        assert_eq!(Reader::new(&got.bytes).unwrap().header().link_type().0, 101);
    }
}

#[test]
fn a_record_at_the_cap_converts_to_pcapng_and_back() {
    for resolution in [Resolution::Micros, Resolution::Nanos] {
        let header = Header::new(
            ByteOrder::Little,
            resolution,
            MAX_RECORD_LEN,
            linktype::ETHERNET,
        )
        .unwrap();
        let mut writer = Writer::new(Vec::new(), header).unwrap();
        let data = vec![0x5A; MAX_RECORD_LEN as usize];
        let time = Timestamp::new(1, 0).unwrap();
        writer.write_record(time, MAX_RECORD_LEN, &data).unwrap();
        let original = writer.into_inner();
        let there = flow::convert(&original).expect("to pcapng");
        let back = flow::convert(&there.bytes).expect("back to pcap");
        assert!(back.bytes == original, "the files differ");
    }
}
