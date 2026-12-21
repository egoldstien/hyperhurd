//! The frame check sequence length across a conversion (`ng.roundtrip`): the pcap header field and the pcapng
//! `if_fcslen` and `epb_flags` carry it both ways where one value says it all, and `Losses::fcs_length` stays set
//! where it cannot be said.

mod pcapng_common;

use pcapkit::Timestamp;
use pcapkit::flow::{self, Losses};
use pcapkit::pcap::{ByteOrder, Header, Reader, Resolution, Writer, linktype};
use pcapkit::pcapng::{self, Block};
use pcapng_common::{END, Endian, epb, idb, opt, shb};

const E: Endian = Endian::Little;

fn pcap_with(words: Option<u8>) -> Vec<u8> {
    let mut header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        100,
        linktype::ETHERNET,
    )
    .unwrap();
    if let Some(words) = words {
        header = header.with_fcs_len_words(words).unwrap();
    }
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    writer
        .write_record(Timestamp::new(1, 0).unwrap(), 6, b"abcdef")
        .unwrap();
    writer.into_inner()
}

fn if_fcslen(value: u8) -> Vec<u8> {
    [opt(E, 13, &[value]), END.to_vec()].concat()
}

fn flags(word: u32) -> Vec<u8> {
    [opt(E, 2, &word.to_le_bytes()), END.to_vec()].concat()
}

/// A file of one interface with `interface_options` and one packet per entry of `packets` (its options).
fn ng(interface_options: &[u8], packets: &[Vec<u8>]) -> Vec<u8> {
    let mut file = [shb(E), idb(E, 1, 100, interface_options)].concat();
    for options in packets {
        file.extend(epb(E, 0, 1, b"abcdef", options));
    }
    file
}

fn header_of(pcap: &[u8]) -> Header {
    *Reader::new(pcap).unwrap().header()
}

#[test]
fn a_pcap_fcs_length_becomes_if_fcslen_and_comes_back() {
    for words in [0u8, 1, 2, 15] {
        let original = pcap_with(Some(words));
        let there = flow::convert(&original).unwrap();
        assert_eq!(there.losses, Losses::default(), "{words} words");
        let Some(Ok(Block::InterfaceDescription(interface))) =
            pcapng::Reader::new(&there.bytes).nth(1)
        else {
            panic!("no interface");
        };
        // Bits, as the draft's text says and the reader reads a multiple of eight.
        assert_eq!(interface.if_fcslen(), Some(words * 16), "{words} words");
        assert_eq!(interface.fcs_len(), Some(usize::from(words) * 2));
        let back = flow::convert(&there.bytes).unwrap();
        assert_eq!(back.bytes, original, "{words} words");
        assert_eq!(back.losses, Losses::default());
    }
}

#[test]
fn a_pcap_without_the_p_bit_states_nothing() {
    let there = flow::convert(&pcap_with(None)).unwrap();
    let Some(Ok(Block::InterfaceDescription(interface))) = pcapng::Reader::new(&there.bytes).nth(1)
    else {
        panic!("no interface");
    };
    assert_eq!(interface.if_fcslen(), None);
    assert_eq!(there.losses, Losses::default());
    assert_eq!(
        header_of(&flow::convert(&there.bytes).unwrap().bytes).fcs_len_words(),
        None
    );
}

#[test]
fn an_interface_fcs_length_becomes_the_pcap_header_field() {
    // 32 as bits and 4 as octets say the same four octets.
    for stated in [32u8, 4] {
        let got = flow::convert(&ng(&if_fcslen(stated), &[vec![]])).unwrap();
        assert_eq!(header_of(&got.bytes).fcs_len_words(), Some(2), "{stated}");
        assert_eq!(got.losses, Losses::default(), "{stated}");
    }
    let got = flow::convert(&ng(&if_fcslen(16), &[vec![]])).unwrap();
    assert_eq!(header_of(&got.bytes).fcs_len_words(), Some(1));
    let got = flow::convert(&ng(&if_fcslen(0), &[vec![]])).unwrap();
    assert_eq!(header_of(&got.bytes).fcs_len_words(), Some(0));
}

#[test]
fn a_packet_fcs_length_becomes_the_pcap_header_field() {
    let got = flow::convert(&ng(&[], &[flags(4 << 5), flags(4 << 5)])).unwrap();
    assert_eq!(header_of(&got.bytes).fcs_len_words(), Some(2));
    assert_eq!(got.losses, Losses::default());
}

#[test]
fn a_packet_fcs_length_overrides_the_interface_and_the_overridden_option_is_lost() {
    let got = flow::convert(&ng(&if_fcslen(32), &[flags(2 << 5)])).unwrap();
    assert_eq!(header_of(&got.bytes).fcs_len_words(), Some(1));
    // The word is carried whole by the header; the interface's 32 is not.
    assert_eq!(
        got.losses,
        Losses {
            options: 1,
            ..Losses::default()
        }
    );
}

#[test]
fn other_flag_bits_are_still_a_lost_option() {
    let got = flow::convert(&ng(&[], &[flags((4 << 5) | 1)])).unwrap();
    assert_eq!(header_of(&got.bytes).fcs_len_words(), Some(2));
    assert_eq!(
        got.losses,
        Losses {
            options: 1,
            ..Losses::default()
        }
    );
}

#[test]
fn a_file_with_no_packets_keeps_its_interface_fcs_length() {
    let got = flow::convert(&ng(&if_fcslen(32), &[])).unwrap();
    assert_eq!(header_of(&got.bytes).fcs_len_words(), Some(2));
    assert_eq!(got.losses, Losses::default());
}

fn lost(file: &[u8], options: u64) {
    let got = flow::convert(file).unwrap();
    assert_eq!(header_of(&got.bytes).fcs_len_words(), None);
    assert_eq!(
        got.losses,
        Losses {
            options,
            fcs_length: true,
            ..Losses::default()
        }
    );
}

#[test]
fn what_one_header_cannot_say_is_still_reported() {
    // Packets that disagree: two lengths, or one stated and one not.
    lost(&ng(&[], &[flags(4 << 5), flags(2 << 5)]), 2);
    lost(&ng(&[], &[flags(4 << 5), vec![]]), 1);
    // Two interfaces with different lengths.
    let two = [
        shb(E),
        idb(E, 1, 100, &if_fcslen(32)),
        idb(E, 1, 100, &if_fcslen(16)),
        epb(E, 0, 1, b"a", &[]),
        epb(E, 1, 1, b"b", &[]),
    ]
    .concat();
    let got = flow::convert(&two).unwrap();
    assert!(got.losses.fcs_length && got.losses.interfaces_merged);
    assert_eq!(header_of(&got.bytes).fcs_len_words(), None);
    // An odd number of octets is not a whole number of 16-bit words, and 32 octets is more than 15 words.
    lost(&ng(&[], &[flags(3 << 5)]), 1);
    lost(&ng(&if_fcslen(0xF8), &[vec![]]), 1);
    // A value the reader cannot read is stated but unusable.
    lost(&ng(&if_fcslen(5), &[vec![]]), 1);
}

#[test]
fn a_header_states_up_to_fifteen_words_and_keeps_its_link_type() {
    let plain = Header::new(ByteOrder::Big, Resolution::Nanos, 100, linktype::ETHERNET).unwrap();
    assert_eq!(plain.with_fcs_len_words(16), None);
    let header = plain.with_fcs_len_words(15).unwrap();
    assert_eq!(header.fcs_len_words(), Some(15));
    assert_eq!(header.link_type(), linktype::ETHERNET);
    // Stating a length again replaces the old one.
    assert_eq!(
        header.with_fcs_len_words(2).unwrap().fcs_len_words(),
        Some(2)
    );
    assert!(!header.anomalies().reserved_link_bits);
}
