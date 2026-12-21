//! The chunked reader, the writer and round trips.

mod pcap_support;

use std::io::{self, Write};

use pcap_support::{file_header, honest, read_chunked, read_whole, record, sample};
use pcapkit::pcap::{
    ByteOrder, Error, Header, MAX_RECORD_LEN, Options, Reader, Resolution, StreamReader,
    WriteError, Writer, linktype,
};
use pcapkit::{LinkType, Timestamp};

const ORDERS: [ByteOrder; 2] = [ByteOrder::Little, ByteOrder::Big];
const RESOLUTIONS: [Resolution; 2] = [Resolution::Micros, Resolution::Nanos];

fn header(snaplen: u32) -> Header {
    Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        snaplen,
        linktype::ETHERNET,
    )
    .unwrap()
}

fn time(secs: u64, nanos: u32) -> Timestamp {
    Timestamp::new(secs, nanos).unwrap()
}

#[test]
fn any_chunking_gives_what_the_whole_input_gives() {
    let mut bad_record = sample(false, false);
    bad_record.extend(record(false, 0, 0, 101, 101, &[0; 101]));
    bad_record.extend(honest(false, 0, 0, b"never reached"));
    let mut short_data = sample(true, true);
    short_data.extend(record(true, 0, 0, 50, 50, b"only this"));
    let files = [
        sample(false, false),
        sample(true, true),
        bad_record,
        short_data,
        sample(false, true)[..30].to_vec(),
        sample(false, true)[..20].to_vec(),
        b"not a capture at all, but long enough".to_vec(),
        Vec::new(),
    ];
    for file in &files {
        for options in [Options::strict(), Options::lenient()] {
            let whole = read_whole(file, options);
            for chunk in 1..=file.len().max(1) {
                assert_eq!(
                    read_chunked(file, options, chunk),
                    whole,
                    "chunk {chunk}, {options:?}, file {file:02x?}"
                );
            }
        }
    }
}

#[test]
fn needed_says_how_many_octets_complete_the_next_item() {
    let file = sample(false, false);
    let mut reader = StreamReader::new(Options::strict());
    let mut fed = 0;
    let mut steps = Vec::new();
    let mut records = 0;
    loop {
        while reader.next_record().unwrap().is_some() {
            records += 1;
        }
        let needed = reader.needed();
        if fed == file.len() {
            break;
        }
        assert!(needed > 0);
        steps.push(needed);
        reader.push(&file[fed..fed + needed]);
        fed += needed;
    }
    // File header; record header and 5 octets; an empty record; record header and 3 octets.
    assert_eq!(steps, [24, 16, 5, 16, 16, 3]);
    assert_eq!(records, 3);
    reader.finish();
    assert_eq!(reader.needed(), 0);
    assert_eq!(reader.next_record(), Ok(None));
}

#[test]
fn a_stream_error_is_final() {
    let mut reader = StreamReader::new(Options::strict());
    reader.push(b"junk");
    let error = Error::BadMagic { found: *b"junk" };
    assert_eq!(reader.next_record(), Err(error));
    reader.push(&sample(false, false));
    assert_eq!(reader.next_record(), Err(error));
    assert_eq!(reader.needed(), 0);
}

#[test]
fn writer_emits_the_octets_of_the_format() {
    for order in ORDERS {
        for resolution in RESOLUTIONS {
            let big = order == ByteOrder::Big;
            let nanos = resolution == Resolution::Nanos;
            let header = Header::new(order, resolution, 100, linktype::ETHERNET).unwrap();
            let mut writer = Writer::new(Vec::new(), header).unwrap();
            writer.write_record(time(9, 5_000), 7, b"abc").unwrap();
            writer.flush().unwrap();
            let mut expected = file_header(big, nanos, 100, 1);
            let frac = if nanos { 5_000 } else { 5 };
            expected.extend(record(big, 9, frac, 3, 7, b"abc"));
            assert_eq!(writer.into_inner(), expected, "{order:?} {resolution:?}");
        }
    }
}

#[test]
fn round_trips_in_every_byte_order_and_resolution() {
    let packets: [(Timestamp, u32, &[u8]); 4] = [
        (time(0, 0), 0, b""),
        (time(1, 1_000), 1, b"a"),
        (time(u64::from(u32::MAX), 999_999_000), 1500, &[0x5A; 64]),
        (time(1_700_000_000, 123_456_000), 3, b"end"),
    ];
    for order in ORDERS {
        for resolution in RESOLUTIONS {
            let header = Header::new(order, resolution, 64, LinkType(65_001)).unwrap();
            let mut writer = Writer::new(Vec::new(), header).unwrap();
            for (timestamp, original, data) in packets {
                writer.write_record(timestamp, original, data).unwrap();
            }
            let file = writer.into_inner();
            let reader = Reader::new(&file).unwrap();
            assert_eq!(*reader.header(), header);
            let found: Vec<_> = reader
                .map(Result::unwrap)
                .map(|r| (r.timestamp.unwrap(), r.original_len, r.data))
                .collect();
            assert_eq!(found, packets);
        }
    }
}

#[test]
fn writer_refuses_what_it_cannot_write_faithfully_and_writes_nothing() {
    let mut writer = Writer::new(Vec::new(), header(4)).unwrap();
    assert!(matches!(
        writer.write_record(time(0, 0), 5, b"abcde"),
        Err(WriteError::ExceedsSnapLen { len: 5, snaplen: 4 })
    ));
    assert!(matches!(
        writer.write_record(time(0, 0), 2, b"abc"),
        Err(WriteError::OriginalShorterThanData {
            len: 3,
            original_len: 2
        })
    ));
    assert!(matches!(
        writer.write_record(time(1 << 32, 0), 0, b""),
        Err(WriteError::SecondsOutOfRange { .. })
    ));
    assert!(matches!(
        writer.write_record(time(0, 1), 0, b""),
        Err(WriteError::UnwritableNanos { nanos: 1 })
    ));
    let past_a_second = Timestamp {
        secs: 0,
        nanos: 1_000_000_000,
    };
    assert!(matches!(
        writer.write_record(past_a_second, 0, b""),
        Err(WriteError::UnwritableNanos { .. })
    ));
    assert_eq!(writer.into_inner().len(), 24);

    let mut writer = Writer::new(Vec::new(), header(u32::MAX)).unwrap();
    let data = vec![0; MAX_RECORD_LEN as usize + 1];
    assert!(matches!(
        writer.write_record(time(0, 0), u32::MAX, &data),
        Err(WriteError::RecordTooLong { .. })
    ));
    writer
        .write_record(time(0, 0), u32::MAX, &data[1..])
        .unwrap();
}

#[test]
fn writer_refuses_a_header_it_must_not_write() {
    let zero = Writer::new(Vec::new(), header(0));
    assert!(matches!(zero, Err(WriteError::ZeroSnapLen)));
    let old = Header {
        version_minor: 3,
        ..header(1)
    };
    assert!(matches!(
        Writer::new(Vec::new(), old),
        Err(WriteError::UnsupportedVersion { major: 2, minor: 3 })
    ));
    let reserved = Header {
        link_info: 0x0001_0001,
        ..header(1)
    };
    assert!(matches!(
        Writer::new(Vec::new(), reserved),
        Err(WriteError::ReservedLinkBits { field: 0x0001_0001 })
    ));
    assert!(matches!(
        Header::new(ByteOrder::Big, Resolution::Nanos, 1, LinkType(65_536)),
        Err(WriteError::LinkTypeTooLarge { link_type: 65_536 })
    ));
}

/// Accepts `room` octets and then fails.
struct Full {
    room: usize,
}

impl Write for Full {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let taken = buf.len().min(self.room);
        if taken == 0 && !buf.is_empty() {
            return Err(io::Error::other("full"));
        }
        self.room -= taken;
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_sink_stops_the_writer() {
    let mut writer = Writer::new(Full { room: 24 + 10 }, header(10)).unwrap();
    assert!(matches!(
        writer.write_record(time(0, 0), 1, b"a"),
        Err(WriteError::Io(_))
    ));
    assert!(matches!(
        writer.write_record(time(0, 0), 1, b"a"),
        Err(WriteError::Poisoned)
    ));
}

#[test]
fn needed_counts_what_is_already_held_of_a_record_header() {
    let file = sample(false, false);
    let mut reader = StreamReader::new(Options::strict());
    reader.push(&file[..24 + 5]);
    assert_eq!(reader.next_record(), Ok(None));
    assert_eq!(reader.needed(), 11);
    reader.push(&file[24 + 5..24 + 16 + 2]);
    assert_eq!(reader.next_record(), Ok(None));
    assert_eq!(reader.needed(), 3);
    let mut fresh = StreamReader::new(Options::strict());
    fresh.push(&file[..24 - 1]);
    assert_eq!(fresh.needed(), 1);
}

#[test]
fn nothing_pushed_after_finish_is_read() {
    let file = sample(false, false);
    let mut reader = StreamReader::new(Options::strict());
    reader.push(&file[..24]);
    reader.finish();
    reader.push(&file[24..]);
    assert_eq!(reader.next_record(), Ok(None));
    assert_eq!(reader.needed(), 0);
}

#[test]
fn a_record_of_the_snaplen_is_written_and_one_more_octet_is_not() {
    let mut writer = Writer::new(Vec::new(), header(8)).unwrap();
    writer.write_record(time(1, 0), 8, &[7; 8]).unwrap();
    assert!(matches!(
        writer.write_record(time(1, 0), 9, &[7; 9]),
        Err(WriteError::ExceedsSnapLen { len: 9, snaplen: 8 })
    ));
    let file = writer.into_inner();
    assert_eq!(file.len(), 24 + 16 + 8);
}

#[test]
fn a_chunk_pushed_after_a_stream_error_is_dropped_not_kept() {
    let mut reader = StreamReader::new(Options::strict());
    reader.push(b"junk");
    let error = reader.next_record().unwrap_err();
    let before = format!("{reader:?}").len();
    reader.push(&vec![0xAA; 20_000]);
    assert_eq!(reader.next_record(), Err(error));
    // The buffer is part of the debug output: it must not have grown by the chunk.
    assert!(format!("{reader:?}").len() < before + 1_000);
}
