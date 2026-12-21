//! A packet block whose captured length exceeds what the block holds (`hostile.caplen`): an error when reading
//! strictly, the rest of the block with a flag when reading leniently.

mod pcapng_common;

use pcapkit::flow;
use pcapng_common::{BOTH, Block, ErrorKind, Feeder, block, epb_body, error, idb, shb, spb, u32b};

#[test]
fn a_lenient_reader_returns_what_an_enhanced_packet_block_holds() {
    for e in BOTH {
        for captured in [5, 8, u32::MAX] {
            let body = epb_body(e, 0, 7, captured, captured, b"abcd");
            let file = [shb(e), idb(e, 1, 0, &[]), block(e, 6, &body)].concat();
            assert_eq!(
                error(&file).kind,
                ErrorKind::BadCapturedLength { captured, room: 4 }
            );
            assert!(flow::packets(&file).unwrap().any(|p| p.is_err()));

            let blocks: Vec<_> = pcapkit::pcapng::Reader::lenient(&file)
                .map(Result::unwrap)
                .collect();
            let Block::EnhancedPacket(packet) = blocks[2] else {
                panic!("not a packet");
            };
            assert!(packet.cut_short);
            assert_eq!((packet.data, packet.ticks), (&b"abcd"[..], 7));
            assert_eq!(packet.original_len, captured);
            assert!(packet.options.is_empty());

            let packets: Vec<_> = flow::packets_lenient(&file)
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(packets[0].anomalies.cut_short);
            assert_eq!(packets[0].data, b"abcd");

            let mut feeder = Feeder::new().strictness(false);
            feeder.push(&file);
            assert!(feeder.finish().is_ok());
        }
    }
}

#[test]
fn the_other_flags_are_still_told_of_a_cut_packet() {
    for e in BOTH {
        let body = epb_body(e, 0, 0, 100, 3, b"abcd");
        let file = [shb(e), idb(e, 1, 50, &[]), block(e, 6, &body)].concat();
        let packet = flow::packets_lenient(&file)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let anomalies = packet.anomalies;
        assert!(anomalies.cut_short && anomalies.exceeds_original && anomalies.exceeds_snaplen);
    }
}

#[test]
fn a_lenient_reader_returns_what_a_simple_packet_block_holds() {
    for e in BOTH {
        let body = [&u32b(e, 9)[..], b"abcd"].concat();
        let file = [shb(e), idb(e, 1, 0, &[]), block(e, 3, &body)].concat();
        assert!(matches!(
            error(&file).kind,
            ErrorKind::BadCapturedLength {
                captured: 9,
                room: 4
            }
        ));
        let packet = flow::packets_lenient(&file)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert!(packet.anomalies.cut_short);
        assert_eq!((packet.data, packet.original_len), (&b"abcd"[..], 9));

        // A block with more than the length says is a different fault and stays an error.
        let file = [shb(e), idb(e, 1, 0, &[]), spb(e, 3, &[0; 8])].concat();
        assert!(
            pcapkit::pcapng::Reader::lenient(&file).any(|b| b.is_err()),
            "accepted"
        );
    }
}
