//! Ethernet and VLAN decoding (`link.ethernet`, `link.vlan`, `link.unsupported`, `hostile.vlan-nest`).

mod flow_common;

use flow_common::{CLIENT, SERVER, frame};
use pcapkit::LinkType;
use pcapkit::link::{
    Error, Link, MAX_VLAN_DEPTH, MacAddr, Protocol, TagKind, Unsupported, VlanTag, decode, ethernet,
};

fn plain(type_or_length: u16, data: &[u8]) -> Vec<u8> {
    frame(SERVER, CLIENT, &[], type_or_length, data)
}

#[test]
fn an_untagged_frame_gives_addresses_type_and_data() {
    let bytes = plain(0x0800, b"data");
    let got = ethernet(&bytes).unwrap();
    assert_eq!(got.destination, MacAddr(SERVER));
    assert_eq!(got.source, MacAddr(CLIENT));
    assert_eq!(got.source.to_string(), "02:00:00:00:00:01");
    assert_eq!((got.type_or_length, got.protocol), (0x0800, Protocol::Ipv4));
    assert_eq!(got.data, b"data");
    assert_eq!(got.vlans.as_slice(), []);
    assert_eq!(
        ethernet(&plain(0x86DD, b"")).unwrap().protocol,
        Protocol::Ipv6
    );
}

#[test]
fn a_frame_shorter_than_its_header_is_an_error() {
    let bytes = plain(0x0800, b"");
    for have in 0..bytes.len() {
        assert_eq!(
            ethernet(&bytes[..have]),
            Err(Error::Truncated { need: 14, have })
        );
    }
    assert!(ethernet(&bytes).is_ok());
}

#[test]
fn service_and_customer_tags_are_split_into_their_fields() {
    // Priority 5, drop eligible, identifier 0xABC; then priority 1, identifier 7.
    let bytes = frame(
        SERVER,
        CLIENT,
        &[(0x88A8, 0xBABC), (0x8100, 0x2007)],
        0x0800,
        b"ip",
    );
    let got = ethernet(&bytes).unwrap();
    assert_eq!(
        got.vlans.as_slice(),
        [
            VlanTag {
                kind: TagKind::Service,
                priority: 5,
                drop_eligible: true,
                vid: 0xABC
            },
            VlanTag {
                kind: TagKind::Customer,
                priority: 1,
                drop_eligible: false,
                vid: 7
            },
        ]
    );
    assert_eq!((got.protocol, got.data), (Protocol::Ipv4, &b"ip"[..]));
    for have in 14..22 {
        assert!(matches!(
            ethernet(&bytes[..have]),
            Err(Error::Truncated { .. })
        ));
    }
}

#[test]
fn tags_beyond_the_cap_are_an_error_and_are_not_walked() {
    let at_cap = vec![(0x8100, 1); MAX_VLAN_DEPTH];
    let bytes = frame(SERVER, CLIENT, &at_cap, 0x0800, b"");
    let got = ethernet(&bytes).unwrap();
    assert_eq!(got.vlans.as_slice().len(), MAX_VLAN_DEPTH);

    let over = vec![(0x8100, 1); MAX_VLAN_DEPTH + 1];
    assert_eq!(
        ethernet(&frame(SERVER, CLIENT, &over, 0x0800, b"")),
        Err(Error::TooManyVlanTags)
    );
    let endless = vec![(0x88A8, 1); 100_000];
    assert_eq!(
        ethernet(&frame(SERVER, CLIENT, &endless, 0x0800, b"")),
        Err(Error::TooManyVlanTags)
    );
}

#[test]
fn what_is_not_decoded_is_reported_with_its_number() {
    let unsupported = |type_or_length, data: &[u8]| match ethernet(&plain(type_or_length, data))
        .unwrap()
        .protocol
    {
        Protocol::Unsupported(found) => found,
        other => panic!("decoded as {other:?}"),
    };
    assert_eq!(unsupported(0x0806, b""), Unsupported::EtherType(0x0806));
    assert_eq!(unsupported(0x0600, b""), Unsupported::EtherType(0x0600));
    assert_eq!(unsupported(0x05DD, b""), Unsupported::UndefinedType(0x05DD));
    assert_eq!(unsupported(0x05FF, b""), Unsupported::UndefinedType(0x05FF));
    assert_eq!(unsupported(0x05DC, b"\x42\x42\x03"), Unsupported::Llc);
    // RFC 1042: DSAP and SSAP 170, control 3, organisation code, EtherType.
    let snap = [170, 170, 3, 0, 0, 0, 0x08, 0x00, 0x45];
    let ip = Unsupported::Snap {
        oui: [0; 3],
        protocol: 0x0800,
    };
    assert_eq!(unsupported(9, &snap), ip);
    assert_eq!(unsupported(0x8870, &snap), ip);
    assert_eq!(unsupported(7, &snap[..7]), Unsupported::Llc);
    // Control 3 is what makes it SNAP.
    let mut other = snap;
    other[2] = 1;
    assert_eq!(unsupported(9, &other), Unsupported::Llc);
}

#[test]
fn another_link_type_is_reported_and_left_alone() {
    let got = decode(LinkType(101), b"\x45\x00").unwrap();
    assert_eq!(
        got,
        Link::Unsupported {
            link_type: LinkType(101),
            data: b"\x45\x00"
        }
    );
    assert!(matches!(
        decode(LinkType(1), &plain(0x0800, b"")),
        Ok(Link::Ethernet(_))
    ));
}

#[test]
fn every_mutation_of_a_tagged_frame_is_read_or_refused() {
    let bytes = frame(SERVER, CLIENT, &[(0x8100, 1)], 0x0800, b"\x45\x00\x00");
    for at in 0..bytes.len() {
        for value in [0, 1, 0x81, 0x88, 0xFF] {
            let mut mutated = bytes.clone();
            mutated[at] = value;
            for end in 0..=mutated.len() {
                let _ = ethernet(&mutated[..end]);
            }
        }
    }
}

#[test]
fn a_tag_cut_short_says_how_much_the_header_through_that_tag_needs() {
    let tags = [(0x8100, 1), (0x88A8, 2)];
    let bytes = frame(SERVER, CLIENT, &tags, 0x0800, b"");
    // Fourteen octets, then four for each tag the type field names.
    for (have, need) in (14..18).zip([18; 4]).chain((18..22).zip([22; 4])) {
        assert_eq!(
            ethernet(&bytes[..have]),
            Err(Error::Truncated { need, have })
        );
    }
    assert!(ethernet(&bytes).is_ok());
}
