//! `hostile.limits`: every cap of [`pcapkit::limits`] at its default value: a value at the cap is accepted and the
//! next one above is rejected, by every reader and writer that enforces it.
//!
//! The default block count, a hundred million, is too many blocks to build; its two tests sit beside the counters in
//! `src/pcapng/reader.rs` and `src/pcapng/writer.rs` and start the count one short of the cap.

mod net_common;
#[path = "pcapng_common.rs"]
mod pcapng_common;

use net_common::{ext, ip4_with, ip6, udp};
use pcapkit::net::overlap::{OverlapTracker, Scope};
use pcapkit::net::{self, Flags};
use pcapkit::pcap::{self, ByteOrder, Header, Resolution, linktype};
use pcapkit::pcapng::{self, RawOption};
use pcapkit::{LinkType, Timestamp, limits, link};
use pcapng_common::{Endian, ErrorKind, Feeder, Limits, Reader, block, idb, opt, shb};

#[test]
fn the_defaults_and_the_old_paths_are_the_constants_of_limits() {
    assert_eq!(limits::MAX_RECORD_LEN, 16 * 1024 * 1024);
    assert_eq!(limits::MAX_BLOCK_LEN, 16 * 1024 * 1024 + 64 * 1024);
    assert_eq!(limits::MAX_OPTIONS, 4096);
    assert_eq!(limits::MAX_INTERFACES, 4096);
    assert_eq!(limits::MAX_SECTIONS, 65_536);
    assert_eq!(limits::MAX_BLOCKS, 100_000_000);
    assert_eq!(limits::MAX_VLAN_DEPTH, 4);
    assert_eq!(limits::MAX_EXT_HEADERS, 16);
    assert_eq!(limits::MAX_TRACKED_DATAGRAMS, 1024);
    assert_eq!(limits::MAX_RANGES_PER_DATAGRAM, 32);
    assert_eq!(limits::MAX_DIGESTS_PER_DATAGRAM, 64);

    for options in [
        pcap::Options::strict(),
        pcap::Options::lenient(),
        pcap::Options::default(),
    ] {
        assert_eq!(options.max_record_len, limits::MAX_RECORD_LEN);
    }
    assert_eq!(
        Limits::default(),
        Limits {
            max_block_len: limits::MAX_BLOCK_LEN,
            max_options: limits::MAX_OPTIONS,
            max_interfaces: limits::MAX_INTERFACES,
            max_sections: limits::MAX_SECTIONS,
            max_blocks: limits::MAX_BLOCKS,
        }
    );

    assert_eq!(pcap::MAX_RECORD_LEN, limits::MAX_RECORD_LEN);
    assert_eq!(pcapng::MAX_BLOCK_LEN, limits::MAX_BLOCK_LEN);
    assert_eq!(pcapng::MAX_OPTIONS, limits::MAX_OPTIONS);
    assert_eq!(pcapng::MAX_INTERFACES, limits::MAX_INTERFACES);
    assert_eq!(pcapng::MAX_SECTIONS, limits::MAX_SECTIONS);
    assert_eq!(pcapng::MAX_BLOCKS, limits::MAX_BLOCKS);
    assert_eq!(link::MAX_VLAN_DEPTH, limits::MAX_VLAN_DEPTH);
    assert_eq!(net::ip6::MAX_EXT_HEADERS, limits::MAX_EXT_HEADERS);
    assert_eq!(
        net::overlap::MAX_TRACKED_DATAGRAMS,
        limits::MAX_TRACKED_DATAGRAMS
    );
    assert_eq!(
        net::overlap::MAX_RANGES_PER_DATAGRAM,
        limits::MAX_RANGES_PER_DATAGRAM
    );
    assert_eq!(
        net::overlap::MAX_DIGESTS_PER_DATAGRAM,
        limits::MAX_DIGESTS_PER_DATAGRAM
    );
}

fn pcap_header() -> Header {
    Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        u32::MAX,
        linktype::ETHERNET,
    )
    .unwrap()
}

/// A whole pcap file of one record of `len` zero octets, built by hand.
fn pcap_file(len: u32) -> Vec<u8> {
    let mut file = pcap_header().encode().to_vec();
    for field in [0, 0, len, len] {
        file.extend(u32::to_le_bytes(field));
    }
    file.resize(file.len() + len as usize, 0);
    file
}

#[test]
fn a_record_at_the_default_length_cap_is_read_and_one_over_is_not() {
    let cap = limits::MAX_RECORD_LEN;
    for options in [pcap::Options::strict(), pcap::Options::lenient()] {
        let file = pcap_file(cap);
        let mut records = pcap::Reader::with_options(&file, options).unwrap();
        assert_eq!(records.next().unwrap().unwrap().data.len(), cap as usize);
        assert_eq!(records.next(), None);
        let mut stream = pcap::StreamReader::new(options);
        stream.push(&file);
        assert_eq!(
            stream.next_record().unwrap().unwrap().data.len(),
            cap as usize
        );

        let file = pcap_file(cap + 1);
        let refused = |error: pcap::Error| {
            assert!(
                matches!(error, pcap::Error::RecordTooLong { limit, .. } if limit == cap),
                "{error:?}"
            );
        };
        let mut records = pcap::Reader::with_options(&file, options).unwrap();
        refused(records.next().unwrap().unwrap_err());
        let mut stream = pcap::StreamReader::new(options);
        stream.push(&file);
        refused(stream.next_record().unwrap_err());
    }
}

#[test]
fn the_pcap_writer_takes_a_record_at_the_cap_and_not_one_over() {
    let data = vec![0; limits::MAX_RECORD_LEN as usize + 1];
    let time = Timestamp::new(0, 0).unwrap();
    let mut writer = pcap::Writer::new(std::io::sink(), pcap_header()).unwrap();
    writer
        .write_record(time, limits::MAX_RECORD_LEN, &data[1..])
        .unwrap();
    assert!(matches!(
        writer.write_record(time, limits::MAX_RECORD_LEN + 1, &data),
        Err(pcap::WriteError::RecordTooLong { .. })
    ));
}

const E: Endian = Endian::Little;

/// The number of blocks of `file`, or the first fault. The whole-input and chunked readers must say the same.
fn blocks_of(file: &[u8]) -> Result<usize, ErrorKind> {
    let mut whole = Ok(0);
    for item in Reader::new(file) {
        match item {
            Ok(_) => whole = whole.map(|n| n + 1),
            Err(error) => whole = Err(error.kind),
        }
    }
    let mut feeder = Feeder::new();
    feeder.push(file);
    let fed = feeder.finish().map_err(|error| error.kind);
    assert_eq!(fed.err(), whole.err(), "chunked and whole reading differ");
    whole
}

#[test]
fn a_block_at_the_default_length_cap_is_read_and_one_step_over_is_not() {
    let cap = limits::MAX_BLOCK_LEN;
    let file = |len: u32| [shb(E), block(E, 0x99, &vec![0; len as usize - 12])].concat();
    assert_eq!(blocks_of(&file(cap)), Ok(2));
    // Block lengths are multiples of four.
    assert_eq!(
        blocks_of(&file(cap + 4)),
        Err(ErrorKind::BlockTooLong {
            length: cap + 4,
            cap
        })
    );
}

#[test]
fn interface_options_at_the_default_cap_are_read_and_one_over_is_not() {
    let cap = limits::MAX_OPTIONS;
    let file = |n| [shb(E), idb(E, 1, 0, &opt(E, 1, b"").repeat(n))].concat();
    assert_eq!(blocks_of(&file(cap)), Ok(2));
    assert_eq!(
        blocks_of(&file(cap + 1)),
        Err(ErrorKind::TooManyOptions { cap })
    );
}

#[test]
fn interfaces_at_the_default_cap_are_read_and_one_over_is_not() {
    let cap = limits::MAX_INTERFACES;
    let file = |n| [shb(E), idb(E, 1, 0, &[]).repeat(n)].concat();
    assert_eq!(blocks_of(&file(cap)), Ok(cap + 1));
    assert_eq!(
        blocks_of(&file(cap + 1)),
        Err(ErrorKind::TooManyInterfaces { cap })
    );
}

#[test]
fn sections_at_the_default_cap_are_read_and_one_over_is_not() {
    let cap = limits::MAX_SECTIONS;
    let file = |n: u64| shb(E).repeat(usize::try_from(n).unwrap());
    assert_eq!(blocks_of(&file(cap)), Ok(usize::try_from(cap).unwrap()));
    assert_eq!(
        blocks_of(&file(cap + 1)),
        Err(ErrorKind::TooManySections { cap })
    );
}

fn refused(result: Result<impl Sized, pcapng::WriteError>) -> ErrorKind {
    match result {
        Err(pcapng::WriteError::Invalid(kind)) => kind,
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("accepted above the cap"),
    }
}

fn pcapng_writer() -> pcapng::Writer<std::io::Sink> {
    pcapng::Writer::new(std::io::sink(), E, &[]).unwrap()
}

#[test]
fn the_pcapng_writer_holds_the_same_default_caps() {
    let comment = RawOption {
        code: pcapng::OPT_COMMENT,
        value: b"",
    };

    let cap = limits::MAX_OPTIONS;
    let mut writer = pcapng_writer();
    writer
        .interface(LinkType(1), 0, &vec![comment; cap])
        .unwrap();
    assert_eq!(
        refused(writer.interface(LinkType(1), 0, &vec![comment; cap + 1])),
        ErrorKind::TooManyOptions { cap }
    );

    let cap = limits::MAX_INTERFACES;
    let mut writer = pcapng_writer();
    for _ in 0..cap {
        writer.interface(LinkType(1), 0, &[]).unwrap();
    }
    assert_eq!(
        refused(writer.interface(LinkType(1), 0, &[])),
        ErrorKind::TooManyInterfaces { cap }
    );

    let cap = limits::MAX_SECTIONS;
    let mut writer = pcapng_writer();
    for _ in 1..cap {
        writer.section(E, &[]).unwrap();
    }
    assert_eq!(
        refused(writer.section(E, &[])),
        ErrorKind::TooManySections { cap }
    );

    // An Enhanced Packet Block is 32 octets of framing around the padded data.
    let cap = limits::MAX_BLOCK_LEN;
    let mut writer = pcapng_writer();
    let interface = writer.interface(LinkType(1), 0, &[]).unwrap();
    let data = vec![0; cap as usize - 28];
    let mut packet = |len: usize| {
        writer.packet(&pcapng::PacketRecord {
            interface,
            ticks: 0,
            original_len: u32::try_from(len).unwrap(),
            data: &data[..len],
            options: &[],
        })
    };
    packet(data.len() - 4).unwrap();
    assert_eq!(
        refused(packet(data.len())),
        ErrorKind::BlockTooLong {
            length: cap + 4,
            cap
        }
    );
}

/// An Ethernet frame with `tags` VLAN tags and nothing after the type.
fn tagged(tags: usize) -> Vec<u8> {
    let mut frame = vec![0; 12];
    for _ in 0..tags {
        frame.extend([0x81, 0x00, 0, 1]);
    }
    frame.extend([0x08, 0x00]);
    frame
}

#[test]
fn vlan_tags_at_the_cap_are_read_and_one_over_is_not() {
    let cap = limits::MAX_VLAN_DEPTH;
    let at = tagged(cap);
    assert_eq!(link::ethernet(&at).unwrap().vlans.as_slice().len(), cap);
    assert_eq!(
        link::ethernet(&tagged(cap + 1)),
        Err(link::Error::TooManyVlanTags)
    );
}

#[test]
fn extension_headers_at_the_cap_are_walked_and_one_over_is_not() {
    let chain = |count: usize| {
        let mut payload = Vec::new();
        for i in 0..count {
            payload.extend(ext(if i + 1 == count { 17 } else { 60 }, &[]));
        }
        payload.extend(udp(b"z"));
        ip6(60, &payload)
    };
    let cap = limits::MAX_EXT_HEADERS;
    let at = chain(cap);
    assert_eq!(
        net::ip6::parse(&at).unwrap().extension_headers().count(),
        cap
    );
    assert_eq!(
        net::ip6::parse(&chain(cap + 1)),
        Err(net::Error::ChainTooDeep)
    );
}

/// An IPv4 first or later fragment of eight octets with identification `id`, `offset` in units of eight octets.
fn fragment(id: u16, offset: u16) -> Vec<u8> {
    let mut packet = ip4_with(17, offset | 0x2000, &[], &[0; 8]);
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet
}

fn observe(tracker: &mut OverlapTracker, packet: &[u8]) -> Flags {
    let network = net::decode(packet, None).network.unwrap();
    tracker.observe(Scope::default(), &network)
}

#[test]
fn datagrams_at_the_tracker_cap_are_all_kept_and_one_over_evicts() {
    let cap = u16::try_from(limits::MAX_TRACKED_DATAGRAMS).unwrap();
    let mut tracker = OverlapTracker::new();
    for id in 0..cap {
        assert_eq!(observe(&mut tracker, &fragment(id, 0)), Flags::EMPTY);
    }
    assert_eq!(tracker.tracked(), limits::MAX_TRACKED_DATAGRAMS);
    assert_eq!(
        observe(&mut tracker, &fragment(cap, 0)),
        Flags::FRAGMENT_STATE_DROPPED
    );
    assert_eq!(tracker.tracked(), limits::MAX_TRACKED_DATAGRAMS);
}

#[test]
fn runs_at_the_tracker_cap_are_all_recorded_and_one_over_is_not() {
    let cap = u16::try_from(limits::MAX_RANGES_PER_DATAGRAM).unwrap();
    let mut tracker = OverlapTracker::new();
    // A hole after every fragment, so that none are joined.
    for run in 0..cap {
        assert_eq!(observe(&mut tracker, &fragment(7, run * 2)), Flags::EMPTY);
    }
    // The last run at the cap was recorded.
    assert_eq!(
        observe(&mut tracker, &fragment(7, (cap - 1) * 2)),
        Flags::DUPLICATE_FRAGMENT
    );
    let over = fragment(7, cap * 2);
    for _ in 0..2 {
        assert_eq!(observe(&mut tracker, &over), Flags::FRAGMENT_STATE_DROPPED);
    }
}

#[test]
fn digests_at_their_cap_tell_a_repeat_and_one_over_is_an_overlap() {
    let cap = u16::try_from(limits::MAX_DIGESTS_PER_DATAGRAM).unwrap();
    let mut tracker = OverlapTracker::new();
    // Touching fragments, one run.
    for at in 0..=cap {
        assert_eq!(observe(&mut tracker, &fragment(7, at)), Flags::EMPTY);
    }
    assert_eq!(
        observe(&mut tracker, &fragment(7, cap - 1)),
        Flags::DUPLICATE_FRAGMENT
    );
    assert_eq!(
        observe(&mut tracker, &fragment(7, cap)),
        Flags::OVERLAPPING_FRAGMENT
    );
}

#[test]
fn completed_datagrams_are_remembered_up_to_the_tracker_cap() {
    let cap = u16::try_from(limits::MAX_TRACKED_DATAGRAMS).unwrap();
    let mut tracker = OverlapTracker::new();
    // The last fragment of the datagram that `fragment(id, 0)` starts.
    let last = |id: u16| {
        let mut packet = ip4_with(17, 1, &[], &[0; 8]);
        packet[4..6].copy_from_slice(&id.to_be_bytes());
        packet
    };
    for id in 0..=cap {
        assert_eq!(observe(&mut tracker, &fragment(id, 0)), Flags::EMPTY);
        assert_eq!(observe(&mut tracker, &last(id)), Flags::EMPTY);
    }
    assert_eq!(tracker.tracked(), 0);
    // The second oldest is still known; the oldest was forgotten and nothing is claimed about it.
    assert_eq!(observe(&mut tracker, &last(1)), Flags::DUPLICATE_FRAGMENT);
    assert_eq!(observe(&mut tracker, &last(0)), Flags::EMPTY);
}
