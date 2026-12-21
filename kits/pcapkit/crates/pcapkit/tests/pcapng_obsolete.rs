//! The obsolete Packet Block (draft-ietf-opsawg-pcapng-06, Appendix A) is read as a packet (`ng.blocks`).

mod pcapng_common;

use pcapkit::Timestamp;
use pcapkit::flow;
use pcapng_common::{
    BOTH, Block, END, Endian, ErrorKind, block, error, idb, opt, pad, read, shb, u16b, u32b,
};

/// A Packet Block with the fields of Figure 19.
fn pb(
    e: Endian,
    id: u16,
    drops: u16,
    ticks: u32,
    cap: u32,
    data: &[u8],
    options: &[u8],
) -> Vec<u8> {
    let body = [
        &u16b(e, id)[..],
        &u16b(e, drops),
        &u32b(e, 0),
        &u32b(e, ticks),
        &u32b(e, cap),
        &u32b(e, 60),
        &pad(data.to_vec()),
        options,
    ]
    .concat();
    block(e, 2, &body)
}

#[test]
fn a_packet_block_is_read_as_a_packet() {
    for e in BOTH {
        let flags = [opt(e, 2, &u32b(e, 1)), END.to_vec()].concat();
        let file = [
            shb(e),
            idb(e, 101, 0, &[]),
            idb(e, 1, 0, &[]),
            pb(e, 1, 3, 2_000_001, 5, b"abcde", &flags),
        ]
        .concat();
        let Block::ObsoletePacket(found) = read(&file).unwrap()[3] else {
            panic!("not a packet block");
        };
        assert_eq!(found.drops_count, 3);
        assert_eq!(found.packet.interface, 1);
        assert_eq!(found.packet.ticks, 2_000_001);
        assert_eq!(found.packet.original_len, 60);
        assert_eq!(found.packet.data, b"abcde");
        assert_eq!(found.packet.options.get(2), Some(&u32b(e, 1)[..]));

        let packets: Vec<_> = flow::packets(&file).unwrap().map(Result::unwrap).collect();
        assert_eq!(packets.len(), 1);
        assert_eq!((packets[0].interface, packets[0].link_type.0), (1, 1));
        assert_eq!(packets[0].time, Timestamp::new(2, 1_000));
        assert_eq!(packets[0].data, b"abcde");
    }
}

#[test]
fn a_packet_block_is_checked_like_an_enhanced_one() {
    for e in BOTH {
        let file = [shb(e), idb(e, 1, 0, &[]), pb(e, 1, 0, 0, 1, b"a", &[])].concat();
        assert_eq!(error(&file).kind, ErrorKind::UnknownInterface { id: 1 });
        let file = [shb(e), idb(e, 1, 0, &[]), pb(e, 0, 0, 0, 9, b"abcd", &[])].concat();
        assert_eq!(
            error(&file).kind,
            ErrorKind::BadCapturedLength {
                captured: 9,
                room: 4
            }
        );
        let packet = flow::packets_lenient(&file)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert!(packet.anomalies.cut_short);
        let short = [shb(e), idb(e, 1, 0, &[]), block(e, 2, &[0; 16])].concat();
        assert!(matches!(
            error(&short).kind,
            ErrorKind::BadBlockLength { .. }
        ));
    }
}

#[test]
fn a_packet_block_is_converted_and_its_drop_count_reported() {
    for e in BOTH {
        let file = [
            shb(e),
            idb(e, 1, 0, &[]),
            pb(e, 0, 3, 1, 1, b"a", &[]),
            pb(e, 0, 0, 2, 1, b"b", &[]),
            pb(e, 0, 0xFFFF, 3, 1, b"c", &[]),
        ]
        .concat();
        let got = flow::convert(&file).unwrap();
        assert_eq!(got.packets, 3);
        assert_eq!(got.losses.drop_counts, 1);
        assert_eq!(got.losses.blocks, 0);
    }
}
