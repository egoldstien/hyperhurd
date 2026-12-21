//! `ng.write` and `ng.roundtrip`.

#[path = "pcapng_common.rs"]
mod common;

use common::*;
use pcapkit::pcapng::{PacketRecord, RawOption, WriteError, Writer};
use pcapkit::{LinkType, Timestamp};

fn option(code: u16, value: &[u8]) -> RawOption<'_> {
    RawOption { code, value }
}

fn record(interface: u32, data: &[u8]) -> PacketRecord<'_> {
    PacketRecord {
        interface,
        ticks: 0,
        original_len: u32::try_from(data.len()).unwrap(),
        data,
        options: &[],
    }
}

#[test]
fn the_written_octets_are_the_blocks_of_the_draft() {
    for e in BOTH {
        let mut writer = Writer::new(Vec::new(), e, &[option(4, b"tool!")]).unwrap();
        writer.interface(LinkType(1), 96, &[]).unwrap();
        writer
            .packet(&PacketRecord {
                interface: 0,
                ticks: (1 << 32) + 2,
                original_len: 9,
                data: b"abcde",
                options: &[option(1, b"hi")],
            })
            .unwrap();
        let options = |code, value: &[u8]| [opt(e, code, value), END.to_vec()].concat();
        let rest = [&b"abcde\0\0\0"[..], &options(1, b"hi")].concat();
        let expected = [
            shb_versioned(e, 1, 0, -1, &options(4, b"tool!")),
            idb(e, 1, 96, &[]),
            block(e, 6, &epb_body(e, 0, (1 << 32) + 2, 5, 9, &rest)),
        ]
        .concat();
        assert_eq!(writer.into_inner(), expected);
    }
}

#[test]
fn write_then_read_returns_the_interfaces_and_packets() {
    let payloads: [&[u8]; 6] = [b"", b"a", b"ab", b"abc", b"abcd", &[0xA5; 1515]];
    for first in BOTH {
        let second = match first {
            Endian::Little => Endian::Big,
            Endian::Big => Endian::Little,
        };
        let mut writer = Writer::new(Vec::new(), first, &[]).unwrap();
        let mut written = Vec::new();
        for (section, e) in [first, second].into_iter().enumerate() {
            if section == 1 {
                writer.section(e, &[option(3, b"os")]).unwrap();
            }
            let offset = u64b(e, 1000);
            // Nanoseconds with an offset, the default, and units of 2^-32 seconds.
            let interfaces: [&[RawOption<'_>]; 3] = [
                &[option(9, &[9]), option(14, &offset)],
                &[option(2, b"eth0")],
                &[option(9, &[0xA0])],
            ];
            for (index, options) in interfaces.iter().enumerate() {
                let link = LinkType(u32::try_from(index).unwrap() + 1);
                let id = writer.interface(link, 2000, options).unwrap();
                assert_eq!(usize::try_from(id), Ok(index), "ids restart per section");
            }
            for (index, data) in payloads.iter().enumerate() {
                let id = u32::try_from(index % 3).unwrap();
                let time = Timestamp::new(1_700_000_000, 123_456_789).unwrap();
                let ticks = writer.ticks(id, time).unwrap();
                writer
                    .packet(&PacketRecord {
                        ticks,
                        ..record(id, data)
                    })
                    .unwrap();
                // What the resolution of the interface can hold.
                let nanos = if id == 1 { 123_456_000 } else { 123_456_789 };
                let expected = Timestamp::new(1_700_000_000, nanos).unwrap();
                written.push((LinkType(id + 1), expected, *data));
            }
        }
        let file = writer.into_inner();
        let blocks = read(&file).unwrap();
        let read_back: Vec<_> = blocks
            .iter()
            .filter_map(Block::packet)
            .map(|p| (p.link_type, p.timestamp.unwrap(), p.data))
            .collect();
        assert_eq!(read_back, written);
        let interfaces: Vec<_> = blocks
            .iter()
            .filter_map(|b| match b {
                Block::InterfaceDescription(i) => {
                    Some((i.id, i.link_type.0, i.snaplen, i.resolution.0))
                }
                _ => None,
            })
            .collect();
        let table = [(0, 1, 2000, 9), (1, 2, 2000, 6), (2, 3, 2000, 0xA0)];
        assert_eq!(interfaces, [table, table].concat());
    }
}

fn refused(result: Result<(), WriteError>) -> ErrorKind {
    match result {
        Err(WriteError::Invalid(kind)) => kind,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_writer_refuses_what_it_should_and_writes_nothing() {
    let e = Endian::Little;
    let mut writer = Writer::new(Vec::new(), e, &[]).unwrap();
    writer.interface(LinkType(1), 4, &[]).unwrap();
    let before = [shb(e), idb(e, 1, 4, &[])].concat();

    assert_eq!(
        refused(writer.packet(&record(1, b""))),
        ErrorKind::UnknownInterface { id: 1 }
    );
    assert!(matches!(
        refused(writer.packet(&record(0, b"abcde"))),
        ErrorKind::BadCapturedLength { captured: 5, .. }
    ));
    assert!(matches!(
        writer.packet(&PacketRecord {
            original_len: 2,
            ..record(0, b"abc")
        }),
        Err(WriteError::OriginalLengthTooSmall { .. })
    ));
    assert!(matches!(
        writer.interface(LinkType(0x1_0000), 0, &[]),
        Err(WriteError::LinkTypeOutOfRange(_))
    ));
    for bad in [
        option(0, b""),
        option(9, &[1, 2]),
        option(14, &[0; 4]),
        option(4, &[0; 4]),
        option(2988, &[0; 3]),
    ] {
        assert!(matches!(
            writer.interface(LinkType(1), 0, &[bad]),
            Err(WriteError::Invalid(ErrorKind::BadOption { .. }))
        ));
    }
    let twice = [option(2, b"a"), option(2, b"b")];
    assert!(writer.interface(LinkType(1), 0, &twice).is_err());
    assert!(matches!(
        writer.interface(LinkType(1), 0, &[option(2, &[0xFF])]),
        Err(WriteError::NotUtf8 { code: 2 })
    ));
    assert!(matches!(
        writer.section(e, &[option(1, &[0xC0])]),
        Err(WriteError::NotUtf8 { code: 1 })
    ));
    assert!(writer.ticks(9, Timestamp::new(0, 0).unwrap()).is_err());
    assert_eq!(writer.into_inner(), before);
}

#[test]
fn the_writer_keeps_within_the_caps_it_is_given() {
    let e = Endian::Big;
    let limits = Limits {
        max_block_len: 64,
        max_options: 1,
        max_interfaces: 1,
        max_sections: 1,
        max_blocks: 3,
    };
    let mut writer = Writer::with_limits(Vec::new(), e, &[], limits).unwrap();
    let two = [option(1, b""), option(1, b"")];
    assert!(writer.interface(LinkType(1), 0, &two).is_err());
    writer.interface(LinkType(1), 0, &[]).unwrap();
    assert!(writer.interface(LinkType(1), 0, &[]).is_err());
    assert!(writer.section(e, &[]).is_err());
    assert!(writer.packet(&record(0, &[0; 33])).is_err());
    writer.packet(&record(0, &[0; 32])).unwrap();
    assert_eq!(
        refused(writer.packet(&record(0, b""))),
        ErrorKind::TooManyBlocks { cap: 3 }
    );
    let file = writer.into_inner();
    let read_back = Reader::with_limits(&file, limits).flatten();
    assert_eq!(read_back.count(), 3);
}

#[test]
fn a_failing_sink_is_reported() {
    let mut small = [0u8; 8];
    let result = Writer::new(&mut small[..], Endian::Little, &[]);
    assert!(matches!(result, Err(WriteError::Io(_))));
}

/// A sink that takes what fits and then fails.
struct Full {
    room: usize,
    taken: Vec<u8>,
}

impl std::io::Write for &mut Full {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let fits = bytes.len().min(self.room);
        if fits == 0 {
            return Err(std::io::Error::other("full"));
        }
        self.room -= fits;
        self.taken.extend_from_slice(&bytes[..fits]);
        Ok(fits)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn nothing_follows_a_block_the_sink_cut_short() {
    let mut sink = Full {
        room: 58,
        taken: Vec::new(),
    };
    let mut writer = Writer::new(&mut sink, Endian::Little, &[]).unwrap();
    writer.interface(LinkType(1), 0, &[]).unwrap();
    assert!(matches!(
        writer.packet(&record(0, b"abcd")),
        Err(WriteError::Io(_))
    ));
    assert!(matches!(
        writer.packet(&record(0, b"")),
        Err(WriteError::Poisoned)
    ));
    assert!(matches!(
        writer.interface(LinkType(1), 0, &[]),
        Err(WriteError::Poisoned)
    ));
    assert!(matches!(
        writer.section(Endian::Little, &[]),
        Err(WriteError::Poisoned)
    ));
}

#[test]
fn a_time_with_a_second_of_nanoseconds_has_no_ticks() {
    let mut writer = Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
    writer.interface(LinkType(1), 0, &[]).unwrap();
    let time = Timestamp {
        secs: 1,
        nanos: 1_000_000_000,
    };
    assert_eq!(
        refused(writer.ticks(0, time).map(|_| ())),
        ErrorKind::TimestampRange { interface: 0 }
    );
}

#[test]
fn a_packet_of_the_interface_snaplen_is_written_and_one_more_octet_is_not() {
    let mut writer = Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
    writer.interface(LinkType(1), 8, &[]).unwrap();
    writer.packet(&record(0, &[1; 8])).unwrap();
    let before = writer.into_inner().len();
    let mut writer = Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
    writer.interface(LinkType(1), 8, &[]).unwrap();
    let error = writer.packet(&record(0, &[1; 9])).unwrap_err();
    assert!(matches!(
        error,
        WriteError::Invalid(ErrorKind::BadCapturedLength {
            captured: 9,
            room: 8
        })
    ));
    assert!(writer.into_inner().len() < before);
}

/// The packet of a writer with one interface, carrying `options`.
fn write_with(options: &[RawOption<'_>]) -> Result<(), WriteError> {
    let mut writer = Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
    writer.interface(LinkType(1), 0, &[]).unwrap();
    writer.packet(&PacketRecord {
        options,
        ..record(0, b"abcd")
    })
}

/// draft-ietf-opsawg-pcapng-06, 3.5: a writer MUST NOT write an option with an invalid length, and 4.3 gives the
/// length of `epb_hash` as "variable, minimum hash type-dependent": CRC32 and Toeplitz are 4 octets, MD-5 16 and
/// SHA-1 20, after the algorithm octet. `epb_verdict` (4.3) likewise: the two Linux verdicts hold a 64-bit value.
#[test]
fn a_hash_or_verdict_shorter_than_its_type_needs_is_not_written() {
    let cases: [(u16, u8, usize); 6] = [
        (3, 2, 4),
        (3, 5, 4),
        (3, 3, 16),
        (3, 4, 20),
        (7, 1, 8),
        (7, 2, 8),
    ];
    for (code, kind, size) in cases {
        let mut value = vec![kind];
        value.extend(vec![0; size]);
        let ok = [option(code, &value)];
        write_with(&ok).unwrap_or_else(|e| panic!("{code} type {kind} in full: {e}"));
        let short = [option(code, &value[..value.len() - 1])];
        assert!(
            matches!(
                write_with(&short),
                Err(WriteError::Invalid(ErrorKind::BadOption { .. }))
            ),
            "{code} type {kind} one octet short"
        );
    }
    // An algorithm or verdict type the draft gives no size for has only the type octet to check.
    write_with(&[option(3, &[0]), option(7, &[0]), option(3, &[9, 1])]).unwrap();
    assert!(write_with(&[option(3, b"")]).is_err());
}

/// draft-ietf-opsawg-pcapng-06, 4.3.1: bits 12 to 15 of the `epb_flags` word are "MUST be set to zero".
#[test]
fn an_epb_flags_word_with_reserved_bits_set_is_not_written() {
    for bit in 12..16 {
        let word = (1u32 << bit).to_le_bytes();
        assert!(
            matches!(
                write_with(&[option(2, &word)]),
                Err(WriteError::Invalid(ErrorKind::BadOption { code: 2, .. }))
            ),
            "bit {bit}"
        );
    }
    let allowed = 0xFFFF_0FFFu32.to_le_bytes();
    write_with(&[option(2, &allowed)]).unwrap();
}
