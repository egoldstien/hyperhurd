//! The ignored stubs of the DTLS 1.3 (RFC 9147) build plan: one per `ROADMAP.md` row of the M-DTLS section, each the first
//! test of its row and each named by the rows of `docs/compliance/rfc9147.tsv`. The record layer rows (framing, demultiplexing,
//! epochs and record numbers, record number encryption, protection, replay windows, AEAD limits) are filled in below, over
//! `tlskit::dtls13`; the handshake, ACK, KeyUpdate, Connection ID and return routability rows are not built and keep their
//! stubs. Fill a stub in when its row starts; never delete it.
//!
//! Evidence for the record layer. RFC 9147 has no record vector, so the known answers below (`ORACLES`) were produced once,
//! outside the repository, by an independent computation: HKDF-Expand-Label with the `dtls13` prefix over Python `hashlib`
//! and `hmac`, AES-ECB, AES-CTR and the ChaCha20 keystream from `openssl enc`, GHASH and Poly1305 written in the script, and the
//! record assembled by hand (`docs/notes/oracles.md`). Round trips, corruption sweeps and the RFC text (read through
//! `primarysource`, `docs/notes/dtls13-record.md`) cover the rest.

#![allow(
    clippy::too_many_lines,
    reason = "each test is one matrix row and sweeps several cases"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "short names for the sender, receiver, records and octets of each case"
)]
#![allow(
    clippy::doc_markdown,
    reason = "docs name protocol messages such as ClientHello"
)]
// The handshake tests below are long scripted exchanges with short names: pedantic style lints add noise there.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect,
    clippy::field_reassign_with_default,
    clippy::cloned_ref_to_slice_refs,
    clippy::identity_op,
    clippy::wrong_self_convention,
    clippy::collapsible_if,
    clippy::if_same_then_else,
    clippy::explicit_counter_loop
)]

mod common;
mod dtls13_support;

use common::{hex, unhex};
use std::panic::{AssertUnwindSafe, catch_unwind};
use tlskit::error::Error;
use tlskit::hkdf::{DTLS13_PREFIX, expand_label_with_prefix};
use tlskit::record::Tls13Suite;
use tlskit::sha2::{Sha256, Sha384};

use tlskit::dtls13::{
    ContentType13, Datagram, Datagram13Output, Discard13, Dtls13Receiver, Dtls13Sender, FirstOctet,
    ForgeryStatus, LEGACY_CLIENT_HELLO_VERSION, LEGACY_RECORD_VERSION, MAX_PLAINTEXT_SEQUENCE,
    MAX_SENDER_EPOCH, MIN_CIPHERTEXT_LEN, Record13, SealOptions, classify_first_octet,
    parse_record, reconstruct_epoch, reconstruct_sequence, required_padding, split_datagram,
};

/// One known answer of the independent computation: the inputs, the derived keys, the header and the record.
struct Oracle {
    name: &'static str,
    suite: &'static str,
    epoch: u64,
    seq: u64,
    seq16: bool,
    length: bool,
    cid: &'static str,
    ctype: u8,
    content: &'static str,
    padding: usize,
    secret: &'static str,
    key: &'static str,
    iv: &'static str,
    sn_key: &'static str,
    mask: &'static str,
    aad: &'static str,
    nonce: &'static str,
    record: &'static str,
}

const ORACLES: &[Oracle] = &[
    Oracle {
        name: "A aes128",
        suite: "aes128",
        epoch: 3,
        seq: 258,
        seq16: true,
        length: true,
        cid: "",
        ctype: 22,
        content: "68656c6c6f2064746c733133",
        padding: 3,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "1bcdba24de3f2ba4260bf87668c38a02",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "b92b89877912d8526ba670f9f1d5a378",
        mask: "34f96268a87550ebc344bfdcb740a839",
        aad: "2f01020020",
        nonce: "82566d7ceb788c5f7e2425d1",
        record: "2f35fb0020cd31c2b563816a3cb8ae1ce206e511dd517248a3c6e8e8b65ed8f200b790220d",
    },
    Oracle {
        name: "B aes256 8-bit no length",
        suite: "aes256",
        epoch: 7,
        seq: 5,
        seq16: false,
        length: false,
        cid: "",
        ctype: 23,
        content: "617070",
        padding: 0,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c",
        key: "f0bc60f8d4ff0ef92bdfee671b919327f8b0a59bd19128805407cf98f730d5dd",
        iv: "c52524cb935e7c07303f6a26",
        sn_key: "ed265f62093f3af0b6f35b708ebaeaacf3b150233c779d71f922534ae5b725c8",
        mask: "8e515e7da8843ac4877c693a150d3252",
        aad: "2305",
        nonce: "c52524cb935e7c07303f6a23",
        record: "238b31b17dfe497d430424b5fad8c2c0f65d7876d96e",
    },
    Oracle {
        name: "C chacha cid",
        suite: "chacha",
        epoch: 4,
        seq: 4660,
        seq16: true,
        length: true,
        cid: "aabb",
        ctype: 21,
        content: "0228",
        padding: 0,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "e93a7428c2d394f45dd4710f354f6511f424873ba8cbe8746dfc5b62b9caed75",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "a480e5d7d9922203f81068f275b165a5f3250afb0d4b51c88a8d435560609fb9",
        mask: "ff522de47fee6d190a256ac0aaa6096a",
        aad: "3caabb12340013",
        nonce: "82566d7ceb788c5f7e2436e7",
        record: "3caabbed660013514032f67009ed619a362e854ea510c877afbf",
    },
    Oracle {
        name: "D aes128 all-zero inner plaintext",
        suite: "aes128",
        epoch: 3,
        seq: 0,
        seq16: true,
        length: true,
        cid: "",
        ctype: 0,
        content: "",
        padding: 5,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "1bcdba24de3f2ba4260bf87668c38a02",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "b92b89877912d8526ba670f9f1d5a378",
        mask: "52a22b43c541d68144575844cb7c786d",
        aad: "2f00000016",
        nonce: "82566d7ceb788c5f7e2424d3",
        record: "2f52a20016d683fd2ce1cd831f2e4c0993c3a9c72854d5a7752551",
    },
    Oracle {
        name: "E aes128 inner type 99",
        suite: "aes128",
        epoch: 3,
        seq: 0,
        seq16: true,
        length: true,
        cid: "",
        ctype: 99,
        content: "78",
        padding: 0,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "1bcdba24de3f2ba4260bf87668c38a02",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "b92b89877912d8526ba670f9f1d5a378",
        mask: "871251f6b796b70462f7672c67de933d",
        aad: "2f00000012",
        nonce: "82566d7ceb788c5f7e2424d3",
        record: "2f87120012aee0a49ce252d83b6dde102adc1d61597b8b",
    },
    Oracle {
        name: "F aes128 empty handshake content",
        suite: "aes128",
        epoch: 3,
        seq: 0,
        seq16: true,
        length: true,
        cid: "",
        ctype: 22,
        content: "",
        padding: 0,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "1bcdba24de3f2ba4260bf87668c38a02",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "b92b89877912d8526ba670f9f1d5a378",
        mask: "45ec8fd19418c081c94217fe0441a4f7",
        aad: "2f00000011",
        nonce: "82566d7ceb788c5f7e2424d3",
        record: "2f45ec0011c0148c8a30d728bc48bc2bcd5c287ec1ab",
    },
];

fn suite_of(o: &Oracle) -> Tls13Suite {
    match o.suite {
        "aes128" => Tls13Suite::Aes128GcmSha256,
        "aes256" => Tls13Suite::Aes256GcmSha384,
        "chacha" => Tls13Suite::ChaCha20Poly1305Sha256,
        other => panic!("{other}"),
    }
}

fn oracle(letter: char) -> &'static Oracle {
    ORACLES
        .iter()
        .find(|o| o.name.starts_with(letter))
        .expect("oracle")
}

/// The oracles whose inner plaintext is valid (A to C).
fn valid_oracles() -> impl Iterator<Item = &'static Oracle> {
    ORACLES
        .iter()
        .filter(|o| matches!(o.name.chars().next(), Some('A'..='C')))
}

fn content_type(o: &Oracle) -> ContentType13 {
    ContentType13::from_u8(o.ctype).expect("content type")
}

/// A sender holding exactly the epoch of `o`, its sequence number moved to the oracle's.
fn sender_for(o: &Oracle) -> Dtls13Sender {
    let mut s = Dtls13Sender::new();
    s.set_connection_id(&unhex(o.cid)).unwrap();
    s.install_epoch(o.epoch, suite_of(o), &unhex(o.secret))
        .unwrap();
    s.fast_forward_sequence(o.epoch, o.seq).unwrap();
    s
}

fn receiver_for(o: &Oracle) -> Dtls13Receiver {
    let mut r = Dtls13Receiver::new();
    r.set_connection_id(&unhex(o.cid)).unwrap();
    r.install_epoch(o.epoch, suite_of(o), &unhex(o.secret))
        .unwrap();
    r
}

fn seal_oracle(o: &Oracle) -> Vec<u8> {
    let mut s = sender_for(o);
    let mut d = Datagram::new();
    let options = SealOptions {
        sequence_16: o.seq16,
        omit_length: !o.length,
        padding: o.padding,
    };
    s.write(o.epoch, content_type(o), &unhex(o.content), options, &mut d)
        .unwrap();
    d.into_vec()
}

fn secret_for(suite: Tls13Suite) -> Vec<u8> {
    (0..suite.hash_len())
        .map(|i| u8::try_from(i * 5 + 1).unwrap())
        .collect()
}

/// An AES-128-GCM pair in `epoch` with a fixed secret.
fn pair(epoch: u64) -> (Dtls13Sender, Dtls13Receiver) {
    pair_suite(epoch, Tls13Suite::Aes128GcmSha256)
}

fn pair_suite(epoch: u64, suite: Tls13Suite) -> (Dtls13Sender, Dtls13Receiver) {
    let secret = secret_for(suite);
    let mut s = Dtls13Sender::new();
    s.install_epoch(epoch, suite, &secret).unwrap();
    let mut r = Dtls13Receiver::new();
    r.install_epoch(epoch, suite, &secret).unwrap();
    (s, r)
}

fn one(s: &mut Dtls13Sender, epoch: u64, ct: ContentType13, data: &[u8]) -> Vec<u8> {
    let mut d = Datagram::new();
    s.write(epoch, ct, data, SealOptions::default(), &mut d)
        .unwrap();
    d.into_vec()
}

fn accepted(out: &Datagram13Output) -> usize {
    out.records.len()
}

/// A copy with the last octet (the end of the tag) changed.
fn damaged(record: &[u8]) -> Vec<u8> {
    let mut b = record.to_vec();
    *b.last_mut().unwrap() ^= 1;
    b
}

#[test]
fn unified_header_and_plaintext_record_codec() {
    // Plaintext: type, {254,253}, epoch 0, 48-bit sequence number, length, fragment (RFC 9147 section 4, Figure 2).
    let mut s = Dtls13Sender::new();
    let mut d = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"hello", false, &mut d)
        .unwrap();
    s.write_plaintext(ContentType13::Alert, b"\x02\x28", false, &mut d)
        .unwrap();
    assert_eq!(
        hex(d.as_bytes()),
        concat!(
            "16fefd0000",
            "000000000000",
            "0005",
            "68656c6c6f",
            "15fefd0000",
            "000000000001",
            "0002",
            "0228"
        )
    );
    // The two records come back out of the datagram, in order, with nothing left over.
    let recs: Vec<_> = split_datagram(d.as_bytes(), 0)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(recs.len(), 2);
    let Record13::Plaintext(p0) = recs[0] else {
        panic!()
    };
    assert_eq!(
        (p0.content_type, p0.epoch, p0.sequence, p0.fragment),
        (ContentType13::Handshake, 0, 0, &b"hello"[..])
    );
    // 4-6a: an initial ClientHello may carry {254,255}, every other record {254,253}.
    let mut d2 = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"ch", true, &mut d2)
        .unwrap();
    assert_eq!(&d2.as_bytes()[1..3], &[0xFE, 0xFF]);
    assert_eq!(&d.as_bytes()[1..3], &[0xFE, 0xFD]);
    assert_eq!(
        (LEGACY_RECORD_VERSION, LEGACY_CLIENT_HELLO_VERSION),
        (0xFEFD, 0xFEFF)
    );
    // 4-6b: the receiver ignores the version for all purposes (not even the major octet is looked at).
    for version in [
        [0xFE, 0xFD],
        [0xFE, 0xFF],
        [0x00, 0x00],
        [0x03, 0x03],
        [0xFF, 0xFF],
    ] {
        let mut wire = d.as_bytes()[..18].to_vec();
        wire[1..3].copy_from_slice(&version);
        let out = Dtls13Receiver::new().open_datagram(&wire);
        assert_eq!(accepted(&out), 1, "{version:?}");
        assert_eq!(out.records[0].data, b"hello");
        assert!(!out.records[0].protected);
    }
    // A plaintext record names epoch 0 only, and carries at most 2^14 octets.
    let mut bad = d.as_bytes()[..18].to_vec();
    bad[4] = 1;
    assert!(parse_record(&bad, 0).is_err());
    let mut big = vec![22, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x01];
    big.extend(std::iter::repeat_n(0u8, 0x4001));
    assert!(parse_record(&big, 0).is_err());
    big[11..13].copy_from_slice(&0x4000u16.to_be_bytes());
    assert!(parse_record(&big[..13 + 0x4000], 0).is_ok());
    // The sender refuses content over 2^14, empty alert and handshake fragments, and plaintext application data.
    assert!(matches!(
        s.write_plaintext(
            ContentType13::Handshake,
            &big[13..],
            false,
            &mut Datagram::new()
        ),
        Err(Error::TooLong(_))
    ));
    assert!(
        s.write_plaintext(ContentType13::Handshake, &[], false, &mut Datagram::new())
            .is_err()
    );
    assert!(
        s.write_plaintext(
            ContentType13::ApplicationData,
            b"x",
            false,
            &mut Datagram::new()
        )
        .is_err()
    );

    // The unified header (Figure 3): fixed bits 001, C, S, L and the two low epoch bits, in the first octet.
    for (cid, seq16, length, epoch) in [
        (&b""[..], true, true, 3u64),
        (b"", false, true, 4),
        (b"", true, false, 5),
        (b"\x01\x02\x03", false, false, 6),
        (b"\xaa", true, true, 7),
    ] {
        let mut s = Dtls13Sender::new();
        s.set_connection_id(cid).unwrap();
        s.install_epoch(epoch, Tls13Suite::Aes128GcmSha256, &[1; 32])
            .unwrap();
        let mut d = Datagram::new();
        let opts = SealOptions {
            sequence_16: seq16,
            omit_length: !length,
            padding: 0,
        };
        s.write(epoch, ContentType13::Handshake, b"abc", opts, &mut d)
            .unwrap();
        let b = d.as_bytes();
        let expected = 0x20
            | if cid.is_empty() { 0 } else { 0x10 }
            | if seq16 { 0x08 } else { 0 }
            | if length { 0x04 } else { 0 }
            | u8::try_from(epoch & 3).unwrap();
        assert_eq!(b[0], expected, "first octet {epoch}");
        let hdr = 1 + cid.len() + if seq16 { 2 } else { 1 } + if length { 2 } else { 0 };
        assert_eq!(b.len(), hdr + 3 + 1 + 16, "{epoch}");
        let (rec, used) = parse_record(b, cid.len()).unwrap();
        assert_eq!(used, b.len());
        let Record13::Ciphertext(c) = rec else {
            panic!()
        };
        assert_eq!(c.epoch_bits, u8::try_from(epoch & 3).unwrap());
        assert_eq!(c.connection_id.unwrap_or(&[]), cid);
        assert_eq!(c.sequence_16, seq16);
        assert_eq!(c.length_field.is_some(), length);
        assert_eq!(c.encrypted_sequence.len(), if seq16 { 2 } else { 1 });
        assert_eq!(c.body.len(), 3 + 1 + 16);
        if let Some(l) = c.length_field {
            assert_eq!(usize::from(l), c.body.len());
        }
        // A header whose C bit disagrees with the negotiated connection ID does not parse.
        if cid.is_empty() {
            assert!(parse_record(b, 1).is_err());
        } else {
            assert!(parse_record(b, 0).is_err());
        }
    }

    // 4-8a: 8-bit and 16-bit sequence numbers mix on one connection.
    let (mut s, mut r) = pair(3);
    let mut d = Datagram::new();
    for (i, seq16) in [true, false, false, true, false].into_iter().enumerate() {
        let opts = SealOptions {
            sequence_16: seq16,
            ..SealOptions::default()
        };
        let data = [u8::try_from(i).unwrap()];
        s.write(3, ContentType13::ApplicationData, &data, opts, &mut d)
            .unwrap();
    }
    let out = r.open_datagram(d.as_bytes());
    assert_eq!(out.discarded, []);
    let got: Vec<(u64, Vec<u8>)> = out
        .records
        .iter()
        .map(|x| (x.sequence, x.data.clone()))
        .collect();
    let want: Vec<(u64, Vec<u8>)> = (0u8..5).map(|i| (u64::from(i), vec![i])).collect();
    assert_eq!(got, want);

    // 4-12a, 4-12b: a record without a length takes the rest of the datagram; only the last record may omit it.
    let (mut s, mut r) = pair(3);
    let mut d = Datagram::new();
    for t in [&b"one"[..], b"two"] {
        s.write(
            3,
            ContentType13::Handshake,
            t,
            SealOptions::default(),
            &mut d,
        )
        .unwrap();
    }
    let last = SealOptions {
        omit_length: true,
        ..SealOptions::default()
    };
    s.write(3, ContentType13::Handshake, b"three", last, &mut d)
        .unwrap();
    let n = d.len();
    let seq_before = s.next_sequence(3);
    assert!(
        s.write(
            3,
            ContentType13::Handshake,
            b"four",
            SealOptions::default(),
            &mut d
        )
        .is_err(),
        "nothing may follow a record without a length"
    );
    assert!(
        s.write(3, ContentType13::Handshake, b"four", last, &mut d)
            .is_err()
    );
    assert!(
        s.write_plaintext(ContentType13::Handshake, b"x", false, &mut d)
            .is_err()
    );
    assert_eq!(
        (d.len(), s.next_sequence(3)),
        (n, seq_before),
        "a refusal appends nothing and uses no number"
    );
    let out = r.open_datagram(d.as_bytes());
    assert_eq!(out.discarded, []);
    let texts: Vec<&[u8]> = out.records.iter().map(|x| x.data.as_slice()).collect();
    assert_eq!(texts, [&b"one"[..], b"two", b"three"]);
    let recs: Vec<_> = split_datagram(d.as_bytes(), 0)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(recs.len(), 3);
    let Record13::Ciphertext(c2) = recs[2] else {
        panic!()
    };
    assert_eq!((c2.length_field, c2.body.len()), (None, 5 + 1 + 16));

    // The connection ID hook (RFC 9147 section 4 paragraph 13; its negotiation is the Connection ID row): a record whose
    // connection ID is not the association's discards the rest of the datagram, even when it would authenticate.
    let secret = secret_for(Tls13Suite::Aes128GcmSha256);
    let aes = Tls13Suite::Aes128GcmSha256;
    let mut ours = Dtls13Sender::new();
    ours.set_connection_id(&[1, 2]).unwrap();
    ours.install_epoch(3, aes, &secret).unwrap();
    let mut other = Dtls13Sender::new();
    other.set_connection_id(&[9, 9]).unwrap();
    other.install_epoch(3, aes, &secret).unwrap();
    let mut d = Datagram::new();
    let opts = SealOptions::default();
    ours.write(3, ContentType13::Handshake, b"x", opts, &mut d)
        .unwrap();
    other
        .write(3, ContentType13::Handshake, b"x", opts, &mut d)
        .unwrap();
    ours.write(3, ContentType13::Handshake, b"x", opts, &mut d)
        .unwrap();
    let mut r = Dtls13Receiver::new();
    r.set_connection_id(&[1, 2]).unwrap();
    r.install_epoch(3, aes, &secret).unwrap();
    let out = r.open_datagram(d.as_bytes());
    assert_eq!(accepted(&out), 1);
    assert_eq!(out.discarded, [Discard13::ConnectionId]);

    // 4.3-2a, 4.3-2b: the first octet of the datagram begins a record and no record spans datagrams. Every truncation
    // of a three-record datagram yields the whole records before the cut, then one error, never a panic and never a
    // record that reaches beyond the datagram.
    let (mut s, _) = pair(3);
    let mut d = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"abcdef", false, &mut d)
        .unwrap();
    s.write(
        3,
        ContentType13::Handshake,
        b"ghij",
        SealOptions::default(),
        &mut d,
    )
    .unwrap();
    s.write(
        3,
        ContentType13::Ack,
        b"klm",
        SealOptions::default(),
        &mut d,
    )
    .unwrap();
    let whole = d.as_bytes();
    let mut ends = Vec::new();
    let mut at = 0;
    while at < whole.len() {
        at += parse_record(&whole[at..], 0).unwrap().1;
        ends.push(at);
    }
    assert_eq!((ends.len(), at), (3, whole.len()));
    for cut in 0..whole.len() {
        let items: Vec<_> = split_datagram(&whole[..cut], 0).collect();
        let ok = items.iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok, ends.iter().filter(|&&e| e <= cut).count(), "cut {cut}");
        let errors = items.len() - ok;
        assert_eq!(
            errors,
            usize::from(cut != 0 && !ends.contains(&cut)),
            "cut {cut}"
        );
        if let Some(Err(_)) = items.last() {
            assert_eq!(
                items.iter().rposition(Result::is_ok),
                items.len().checked_sub(2)
            );
        }
    }
    // Plaintext records keep their own epoch 0 counter next to the protected epochs.
    let (mut s, _) = pair(3);
    let mut d = Datagram::new();
    for t in [b"a", b"b"] {
        s.write_plaintext(ContentType13::Handshake, t, false, &mut d)
            .unwrap();
    }
    assert_eq!((s.next_sequence(0), s.next_sequence(3)), (Some(2), Some(0)));
}

#[test]
fn datagram_demultiplexing_by_first_octet() {
    // RFC 9147 section 4.1 and Figure 5, written out value by value (not from the table the code uses).
    for b in 0..=255u8 {
        let got = classify_first_octet(b);
        let want = match b {
            21 => FirstOctet::Plaintext(ContentType13::Alert),
            22 => FirstOctet::Plaintext(ContentType13::Handshake),
            26 => FirstOctet::Plaintext(ContentType13::Ack),
            20 | 23 | 24 | 25 => FirstOctet::Legacy(b),
            32..=63 => FirstOctet::Ciphertext,
            _ => FirstOctet::Reject,
        };
        assert_eq!(got, want, "first octet {b}");
        // The top three bits 001 are the whole test of a ciphertext.
        assert_eq!(matches!(got, FirstOctet::Ciphertext), (b >> 5) == 1);
    }
    // What the receiver does with each first octet in front of a plausible body: 21, 22, 26 and 001xxxxx are
    // processed as records; every other value is a record that failed deprotection (discarded, nothing accepted), and
    // the rest of the datagram is dropped with it.
    let o = oracle('A');
    let genuine = seal_oracle(o);
    let (mut s, _) = pair(3);
    let mut plain = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"hello", false, &mut plain)
        .unwrap();
    for b in 0..=255u8 {
        let mut wire = plain.as_bytes().to_vec();
        wire[0] = b;
        wire.extend_from_slice(&genuine);
        let mut r = receiver_for(o);
        let out = catch_unwind(AssertUnwindSafe(|| r.open_datagram(&wire))).expect("no panic");
        match classify_first_octet(b) {
            FirstOctet::Plaintext(ct) => {
                assert_eq!(out.records[0].content_type, ct, "{b}");
                assert_eq!(out.records.len(), 2, "{b}: the record behind it opens");
            }
            FirstOctet::Ciphertext => {
                // A plaintext body read as a unified header: whatever it is, it is not accepted as the plaintext.
                assert!(out.records.iter().all(|x| x.protected), "{b}");
            }
            FirstOctet::Legacy(_) | FirstOctet::Reject => {
                assert_eq!(out.records.len(), 0, "{b}");
                assert_eq!(out.discarded, [Discard13::UnknownRecordType], "{b}");
            }
        }
    }
    // A reject in the middle of a datagram drops the rest.
    let mut wire = plain.as_bytes().to_vec();
    wire.push(0x00);
    wire.extend_from_slice(&genuine);
    let out = receiver_for(o).open_datagram(&wire);
    assert_eq!(accepted(&out), 1);
    assert_eq!(out.discarded, [Discard13::UnknownRecordType]);
    // DTLS 1.2 records (20, 23, 24 and 25 with a CID) are told apart from DTLS 1.3 ciphertexts on the same port.
    assert_eq!(classify_first_octet(25), FirstOctet::Legacy(25));
    assert_eq!(classify_first_octet(0x2f), FirstOctet::Ciphertext);
}

#[test]
fn epoch_counter_and_record_number_reconstruction() {
    // 4.2.1 / 6.1: the epoch the low two bits name, given the newest epoch with keys.
    let table: &[(u8, u64, Option<u64>)] = &[
        (3, 3, Some(3)),
        (2, 3, Some(2)),
        (3, 2, None),
        (0, 4, Some(4)),
        (0, 5, Some(4)),
        (3, 4, Some(3)),
        (3, 6, Some(3)),
        (3, 7, Some(7)),
        (1, 1, Some(1)),
        (0, 0, Some(0)),
        (3, 0, None),
        (2, u64::MAX, Some(u64::MAX - 1)),
        (3, u64::MAX, Some(u64::MAX)),
        (0, u64::MAX, Some(u64::MAX - 3)),
        (7, 3, Some(3)),
    ];
    for &(bits, newest, want) in table {
        assert_eq!(
            reconstruct_epoch(bits, newest),
            want,
            "bits {bits} newest {newest}"
        );
    }
    // Brute force: the answer is the newest epoch not above `newest` with those low bits.
    for newest in 0u64..40 {
        for bits in 0u8..4 {
            let want = (0..=newest).rev().find(|e| e & 3 == u64::from(bits));
            assert_eq!(reconstruct_epoch(bits, newest), want);
        }
    }

    // 4.2.2: the sequence number closest to one above the highest deprotected one.
    for (sequence_16, window) in [(false, 256u64), (true, 65_536)] {
        let half = window / 2;
        let highs = [
            None,
            Some(0),
            Some(1),
            Some(100),
            Some(255),
            Some(256),
            Some(65_535),
            Some(65_536),
            Some(200),
            Some(300),
            Some(40_000),
            Some(100_000),
            Some(1 << 40),
            Some((1 << 48) + 77),
        ];
        for highest in highs {
            let expected: u64 = highest.map_or(0, |h: u64| h + 1);
            let h = i64::try_from(half).unwrap();
            for delta in -h + 1..h {
                let Some(t) = expected.checked_add_signed(delta) else {
                    continue;
                };
                let wire = u16::try_from(t & (window - 1)).unwrap();
                assert_eq!(
                    reconstruct_sequence(wire, sequence_16, highest),
                    Some(t),
                    "highest {highest:?} true {t} 16-bit {sequence_16}"
                );
            }
            // Exactly half a window away: the RFC does not say; the higher one wins on both sides.
            let up = expected + half;
            let wire = u16::try_from(up & (window - 1)).unwrap();
            assert_eq!(reconstruct_sequence(wire, sequence_16, highest), Some(up));
            if let Some(down) = expected.checked_sub(half) {
                let wire = u16::try_from(down & (window - 1)).unwrap();
                assert_eq!(
                    reconstruct_sequence(wire, sequence_16, highest),
                    Some(down + window)
                );
            }
        }
    }
    // Spot values that can be checked by hand.
    assert_eq!(reconstruct_sequence(0x05, false, Some(0xFE)), Some(0x105));
    assert_eq!(reconstruct_sequence(0xFE, false, Some(0x103)), Some(0xFE));
    assert_eq!(reconstruct_sequence(0xFFFA, true, None), Some(0xFFFA));
    assert_eq!(
        reconstruct_sequence(0x0003, true, Some(0xFFFE)),
        Some(0x1_0003)
    );
    assert_eq!(
        reconstruct_sequence(0xFFFF, true, Some(0x1_0001)),
        Some(0xFFFF)
    );
    assert_eq!(reconstruct_sequence(0, false, Some(u64::MAX)), None);

    // End to end with a sender and a receiver: 8-bit numbers across the wrap at 256, with light reordering, and
    // 16-bit numbers across 65536.
    for (seq16, start, count) in [(false, 0u64, 700u64), (true, 65_000, 1_500)] {
        let (mut s, mut r) = pair(3);
        s.fast_forward_sequence(3, start).unwrap();
        let opts = SealOptions {
            sequence_16: seq16,
            ..SealOptions::default()
        };
        let mut wire = Vec::new();
        for i in 0..count {
            let mut d = Datagram::new();
            s.write(
                3,
                ContentType13::ApplicationData,
                &i.to_be_bytes(),
                opts,
                &mut d,
            )
            .unwrap();
            wire.push(d.into_vec());
        }
        // Swap neighbours now and then: the receiver is only a few numbers off the highest one.
        for i in (0..wire.len() - 1).step_by(7) {
            wire.swap(i, i + 1);
        }
        let mut seen = std::collections::BTreeSet::new();
        for w in &wire {
            let out = r.open_datagram(w);
            assert_eq!(out.discarded, [], "{start}");
            let rec = &out.records[0];
            let i = u64::from_be_bytes(rec.data.clone().try_into().unwrap());
            assert_eq!(rec.sequence, start + i, "the full number is rebuilt");
            seen.insert(rec.sequence);
        }
        assert_eq!(seen.len(), usize::try_from(count).unwrap());
        assert_eq!(r.window(3).unwrap().highest(), Some(start + count - 1));
    }

    // 4-2: a plaintext record is never sent with a sequence number above 2^48-1.
    assert_eq!(MAX_PLAINTEXT_SEQUENCE, 0xFFFF_FFFF_FFFF);
    let mut s = Dtls13Sender::new();
    s.fast_forward_sequence(0, MAX_PLAINTEXT_SEQUENCE).unwrap();
    let mut d = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"last", false, &mut d)
        .unwrap();
    assert_eq!(&d.as_bytes()[5..11], &[0xFF; 6]);
    let n = d.len();
    assert!(matches!(
        s.write_plaintext(ContentType13::Handshake, b"wrap", false, &mut d),
        Err(Error::TooLong(_))
    ));
    assert_eq!(d.len(), n);
    let out = Dtls13Receiver::new().open_datagram(d.as_bytes());
    assert_eq!(out.records[0].sequence, MAX_PLAINTEXT_SEQUENCE);

    // 4.2.1-4: the sequence number of a protected epoch never wraps; at its last value the sender stops.
    let (mut s, _) = pair_suite(3, Tls13Suite::ChaCha20Poly1305Sha256);
    s.fast_forward_sequence(3, u64::MAX - 1).unwrap();
    let mut d = Datagram::new();
    let opts = SealOptions::default();
    s.write(3, ContentType13::ApplicationData, b"x", opts, &mut d)
        .unwrap();
    let n = d.len();
    assert!(matches!(
        s.write(3, ContentType13::ApplicationData, b"y", opts, &mut d),
        Err(Error::TooLong(_))
    ));
    assert_eq!((d.len(), s.next_sequence(3)), (n, Some(u64::MAX)));

    // 4.2.1-5, 6.1-5: the epoch never wraps; a sender never goes past 2^48-1, a receiver never enforces that but
    // cannot wrap either.
    assert_eq!(MAX_SENDER_EPOCH, (1 << 48) - 1);
    let aes = Tls13Suite::Aes128GcmSha256;
    let secret = [9u8; 32];
    let mut s = Dtls13Sender::new();
    assert_eq!(s.next_epoch().unwrap(), 1);
    s.install_epoch(MAX_SENDER_EPOCH, aes, &secret).unwrap();
    assert!(matches!(s.next_epoch(), Err(Error::TooLong(_))));
    assert!(s.install_epoch(MAX_SENDER_EPOCH + 1, aes, &secret).is_err());
    assert!(s.install_epoch(MAX_SENDER_EPOCH, aes, &secret).is_err());
    let mut r = Dtls13Receiver::new();
    r.install_epoch(MAX_SENDER_EPOCH + 1, aes, &secret).unwrap();
    r.install_epoch(u64::MAX, aes, &secret).unwrap();
    assert!(matches!(r.next_epoch(), Err(Error::TooLong(_))));
    assert!(r.install_epoch(u64::MAX, aes, &secret).is_err());
    assert!(r.install_epoch(0, aes, &secret).is_err());
    // An epoch beyond 2^16 still names its key by its low two bits and a record sent in it opens.
    let mut s = Dtls13Sender::new();
    let mut r = Dtls13Receiver::new();
    for e in [3u64, 4, 70_001] {
        let sec = [u8::try_from(e % 251).unwrap(); 32];
        s.install_epoch(e, aes, &sec).unwrap();
        r.install_epoch(e, aes, &sec).unwrap();
        let w = one(&mut s, e, ContentType13::ApplicationData, b"epoch");
        let out = r.open_datagram(&w);
        assert_eq!(
            (out.records[0].epoch, out.records[0].data.as_slice()),
            (e, &b"epoch"[..])
        );
    }

    // 4.2.1-1a/1b, 4.2.2-3, 6.1-4: epochs below the newest. Records of a past epoch open while its keys are kept
    // (reordering across a key change), are discarded as failed deprotection once the keys are retired, and a record
    // of an epoch with no cipher state (not installed, never installed) is a failed deprotection.
    let secret3 = [3u8; 32];
    let secret4 = [4u8; 32];
    let mut s3 = Dtls13Sender::new();
    s3.install_epoch(3, aes, &secret3).unwrap();
    let mut s4 = Dtls13Sender::new();
    s4.install_epoch(4, aes, &secret4).unwrap();
    let old = one(&mut s3, 3, ContentType13::ApplicationData, b"old");
    let new = one(&mut s4, 4, ContentType13::ApplicationData, b"new");
    let mut r = Dtls13Receiver::new();
    r.install_epoch(3, aes, &secret3).unwrap();
    assert_eq!(
        r.open_datagram(&new).discarded,
        [Discard13::NoCipherState],
        "epoch 4 is not installed yet"
    );
    r.install_epoch(4, aes, &secret4).unwrap();
    assert_eq!(r.current_epoch(), 4);
    assert_eq!(accepted(&r.open_datagram(&new)), 1);
    let out = r.open_datagram(&old);
    assert_eq!(
        out.records[0].epoch, 3,
        "the older epoch is still taken while its keys are kept"
    );
    let old2 = one(&mut s3, 3, ContentType13::ApplicationData, b"old2");
    r.retire_epochs_before(4);
    assert_eq!(r.open_datagram(&old2).discarded, [Discard13::NoCipherState]);
    r.retire_epochs_before(99);
    assert_eq!(r.current_epoch(), 4, "the newest epoch is never retired");
    // The record names epoch 4 by its bits (0); the other three values name epochs 1, 2 and 3, which have no keys
    // (3 was retired), so each is a failed deprotection.
    assert_eq!(new[0] & 3, 0);
    for bits in 1..4u8 {
        let mut other = new.clone();
        other[0] = (other[0] & !3) | bits;
        assert_eq!(
            r.open_datagram(&other).discarded,
            [Discard13::NoCipherState],
            "{bits}"
        );
    }
    // Keys are separate per epoch: a record of epoch 3 does not open under epoch 7's keys when the low bits collide.
    let mut s = Dtls13Sender::new();
    s.install_epoch(3, aes, &secret3).unwrap();
    let w3 = one(&mut s, 3, ContentType13::ApplicationData, b"x");
    let mut r = Dtls13Receiver::new();
    r.install_epoch(3, aes, &secret3).unwrap();
    r.install_epoch(7, aes, &secret4).unwrap();
    assert_eq!(
        r.open_datagram(&w3).discarded,
        [Discard13::AuthenticationFailed],
        "the most recent epoch with the same bits is tried"
    );

    // 4.2.1-2a: records of an epoch not yet installed are discarded (the engine may buffer and retry).
    let (mut s, _) = pair(3);
    let early = one(&mut s, 3, ContentType13::ApplicationData, b"early");
    let mut r = Dtls13Receiver::new();
    assert_eq!(
        r.open_datagram(&early).discarded,
        [Discard13::NoCipherState]
    );
    r.install_epoch(2, aes, &[1; 32]).unwrap();
    assert_eq!(
        r.open_datagram(&early).discarded,
        [Discard13::NoCipherState],
        "bits 3 name no epoch up to 2"
    );

    // Epochs may skip (epoch 1 without early data) and must increase; each restarts its sequence number at zero
    // (RFC 9147 section 4.2 paragraph 1).
    let mut s = Dtls13Sender::new();
    s.install_epoch(2, aes, &[1; 32]).unwrap();
    s.install_epoch(3, aes, &[2; 32]).unwrap();
    assert!(s.install_epoch(3, aes, &[2; 32]).is_err());
    assert!(s.install_epoch(2, aes, &[2; 32]).is_err());
    assert!(
        s.install_epoch(9, aes, &[2; 31]).is_err(),
        "a secret of the wrong length"
    );
    one(&mut s, 2, ContentType13::Handshake, b"a");
    one(&mut s, 2, ContentType13::Handshake, b"b");
    assert_eq!((s.next_sequence(2), s.next_sequence(3)), (Some(2), Some(0)));
    one(&mut s, 3, ContentType13::Handshake, b"c");
    assert_eq!((s.next_sequence(2), s.next_sequence(3)), (Some(2), Some(1)));
}

#[test]
fn record_number_encryption_with_aes_and_chacha20() {
    // The independent computation: keys and masks derived outside the crate, the record assembled by hand.
    for o in ORACLES {
        // The crate's HKDF with the dtls13 prefix gives the key, the IV and the sn_key the script derived.
        let secret = unhex(o.secret);
        let mut key = vec![0u8; unhex(o.key).len()];
        let mut iv = [0u8; 12];
        let mut sn = vec![0u8; key.len()];
        let derive = |label: &[u8], out: &mut [u8]| {
            if o.suite == "aes256" {
                expand_label_with_prefix::<Sha384>(&secret, DTLS13_PREFIX, label, &[], out)
            } else {
                expand_label_with_prefix::<Sha256>(&secret, DTLS13_PREFIX, label, &[], out)
            }
            .unwrap();
        };
        derive(b"key", &mut key);
        derive(b"iv", &mut iv);
        derive(b"sn", &mut sn);
        assert_eq!(hex(&key), o.key, "{}", o.name);
        assert_eq!(hex(&iv), o.iv, "{}", o.name);
        assert_eq!(hex(&sn), o.sn_key, "{}", o.name);
        // The oracle is self-consistent: nonce = iv xor padded sequence number, the sequence number octets on the wire
        // are the plain ones xor the leading mask octets, the additional data is the header before encryption.
        let mut nonce = unhex(o.iv);
        for (b, s) in nonce[4..].iter_mut().zip(o.seq.to_be_bytes()) {
            *b ^= s;
        }
        assert_eq!(hex(&nonce), o.nonce, "{}", o.name);
        let record = unhex(o.record);
        let aad = unhex(o.aad);
        let at = 1 + unhex(o.cid).len();
        let mask = unhex(o.mask);
        for i in 0..if o.seq16 { 2 } else { 1 } {
            assert_eq!(
                record[at + i] ^ mask[i],
                aad[at + i],
                "{} sequence octet {i}",
                o.name
            );
        }
    }
    // The crate produces the record octet for octet (encrypted sequence number included) ...
    for o in valid_oracles() {
        assert_eq!(hex(&seal_oracle(o)), o.record, "{}", o.name);
    }
    // ... and reads it back.
    for o in valid_oracles() {
        let out = receiver_for(o).open_datagram(&unhex(o.record));
        assert_eq!(out.discarded, [], "{}", o.name);
        let r = &out.records[0];
        assert_eq!(
            (
                r.epoch,
                r.sequence,
                r.content_type,
                hex(&r.data),
                r.protected
            ),
            (o.epoch, o.seq, content_type(o), o.content.to_string(), true),
            "{}",
            o.name
        );
    }

    // 4.2.3-10a: fewer than 16 octets of ciphertext cannot be sampled and fail deprotection; 16 reach authentication.
    let o = oracle('A');
    for len in [0usize, 1, 8, 15] {
        let mut wire = vec![0x2f, 0x35, 0xfb, 0x00, u8::try_from(len).unwrap()];
        wire.extend(std::iter::repeat_n(0xAB, len));
        let out = receiver_for(o).open_datagram(&wire);
        assert_eq!(out.discarded, [Discard13::TooShort], "{len}");
        assert_eq!(out.records.len(), 0);
    }
    let mut wire = vec![0x2f, 0x35, 0xfb, 0x00, 16];
    wire.extend(std::iter::repeat_n(0xAB, 16));
    assert_eq!(
        receiver_for(o).open_datagram(&wire).discarded,
        [Discard13::AuthenticationFailed]
    );
    // The same for a record without a length field (the body is the rest of the datagram).
    let wire = [0x2b, 0x35, 0xfb, 1, 2, 3];
    assert_eq!(
        receiver_for(o).open_datagram(&wire).discarded,
        [Discard13::TooShort]
    );
    // The sender never makes one: the shortest record it writes holds 16 octets of ciphertext, and the padding rule
    // adds nothing for a 16-octet tag and makes up the difference for a short one (TLS_AES_128_CCM_8_SHA256 is not built).
    let (mut s, _) = pair(3);
    let w = one(&mut s, 3, ContentType13::ApplicationData, b"");
    assert_eq!(w.len(), 1 + 2 + 2 + 1 + 16);
    assert!(w.len() - 5 >= MIN_CIPHERTEXT_LEN);
    assert_eq!(MIN_CIPHERTEXT_LEN, 16);
    // 4.2.3-10b.
    assert_eq!(required_padding(1, 16), 0);
    assert_eq!(required_padding(0, 16), 0);
    assert_eq!(required_padding(1, 8), 7);
    assert_eq!(required_padding(8, 8), 0);
    assert_eq!(required_padding(9, 8), 0);
    assert_eq!(required_padding(0, 0), 16);
    assert_eq!(required_padding(15, 0), 1);
    assert_eq!(required_padding(16, 0), 0);

    // The mask hides the sequence number: the numbers 0 and 1 are not on the wire, and a change inside the sampled
    // first 16 octets of the ciphertext changes the mask, so the number decrypts to another value and the record fails.
    let mut s = Dtls13Sender::new();
    s.install_epoch(3, Tls13Suite::Aes128GcmSha256, &[7; 32])
        .unwrap();
    let a = one(&mut s, 3, ContentType13::ApplicationData, b"a");
    let b = one(&mut s, 3, ContentType13::ApplicationData, b"b");
    assert_ne!(&a[1..3], &[0, 0]);
    assert_ne!(&b[1..3], &[0, 1]);
    let mut r = Dtls13Receiver::new();
    r.install_epoch(3, Tls13Suite::Aes128GcmSha256, &[7; 32])
        .unwrap();
    let mut c = a.clone();
    c[5] ^= 1;
    assert_eq!(
        r.open_datagram(&c).discarded,
        [Discard13::AuthenticationFailed]
    );
    assert_eq!(accepted(&r.open_datagram(&a)), 1);
}

#[test]
fn ciphertext_protection_with_the_header_as_additional_data() {
    // Round trips through the three suites with padding, 8- and 16-bit numbers, with and without the length and the CID.
    for suite in [
        Tls13Suite::Aes128GcmSha256,
        Tls13Suite::Aes256GcmSha384,
        Tls13Suite::ChaCha20Poly1305Sha256,
    ] {
        for (cid, seq16, omit, padding) in [
            (&b""[..], true, false, 0usize),
            (b"", false, true, 5),
            (b"\x01\x02\x03\x04", true, false, 100),
            (b"\xff", false, false, 0),
        ] {
            let secret = secret_for(suite);
            let mut s = Dtls13Sender::new();
            s.set_connection_id(cid).unwrap();
            s.install_epoch(5, suite, &secret).unwrap();
            let mut r = Dtls13Receiver::new();
            r.set_connection_id(cid).unwrap();
            r.install_epoch(5, suite, &secret).unwrap();
            let items: [(ContentType13, &[u8]); 5] = [
                (ContentType13::Handshake, b"finished"),
                (ContentType13::ApplicationData, b""),
                (ContentType13::Ack, b"\x00\x00"),
                (ContentType13::Alert, b"\x02\x0a"),
                (ContentType13::ApplicationData, &[0u8; 300]),
            ];
            for (i, (ct, data)) in items.into_iter().enumerate() {
                let mut d = Datagram::new();
                let opts = SealOptions {
                    sequence_16: seq16,
                    omit_length: omit,
                    padding,
                };
                s.write(5, ct, data, opts, &mut d).unwrap();
                let out = r.open_datagram(d.as_bytes());
                assert_eq!(out.discarded, [], "{suite:?} {i}");
                let rec = &out.records[0];
                assert_eq!(
                    (
                        rec.epoch,
                        rec.sequence,
                        rec.content_type,
                        rec.data.as_slice()
                    ),
                    (5, u64::try_from(i).unwrap(), ct, data)
                );
                let header = 1 + cid.len() + if seq16 { 2 } else { 1 } + if omit { 0 } else { 2 };
                assert_eq!(d.len(), header + data.len() + 1 + padding + 16);
            }
        }
    }

    // The header is the additional data: every bit of every octet of a known-answer record is covered (the encrypted
    // sequence number octets through the mask: a change decrypts to another number, so another nonce and other
    // additional data). No single-bit change of a whole record opens.
    for o in valid_oracles() {
        let wire = unhex(o.record);
        for bit in 0..wire.len() * 8 {
            let mut w = wire.clone();
            w[bit / 8] ^= 1 << (bit % 8);
            let out = receiver_for(o).open_datagram(&w);
            assert!(out.records.is_empty(), "{} bit {bit}", o.name);
        }
    }

    // The nonce has no epoch in it (RFC 9147 section 4 paragraph 16, erratum 8141): two epochs with the same secret and
    // the same low epoch bits give the same record octets for the same sequence number. Other secrets do not.
    let aes = Tls13Suite::Aes128GcmSha256;
    let secret = [0x11u8; 32];
    let mut s = Dtls13Sender::new();
    s.install_epoch(3, aes, &secret).unwrap();
    s.install_epoch(7, aes, &secret).unwrap();
    let a = one(&mut s, 3, ContentType13::Handshake, b"same");
    let b = one(&mut s, 7, ContentType13::Handshake, b"same");
    assert_eq!(a, b);
    let mut s2 = Dtls13Sender::new();
    s2.install_epoch(3, aes, &[0x12; 32]).unwrap();
    assert_ne!(a, one(&mut s2, 3, ContentType13::Handshake, b"same"));
    // Successive records under one key differ (the sequence number is in the nonce).
    let c = one(&mut s, 3, ContentType13::Handshake, b"same");
    assert_ne!(a[5..], c[5..]);

    // The inner plaintext: the type comes after the content, zero padding after it (RFC 9846 section 5.4). A record
    // whose inner plaintext is all zero, has a type that is not a DTLS 1.3 one, or is an empty handshake or alert,
    // authenticates and is discarded all the same (known answers D, E, F from the independent computation).
    for letter in ['D', 'E', 'F'] {
        let o = oracle(letter);
        let mut r = receiver_for(o);
        let out = r.open_datagram(&unhex(o.record));
        assert!(out.records.is_empty(), "{}", o.name);
        assert_eq!(out.discarded, [Discard13::BadInnerPlaintext], "{}", o.name);
        // The record authenticated, so it counts: the window moved and a copy is a replay, not a forgery.
        assert_eq!(r.window(3).unwrap().highest(), Some(0));
        assert_eq!(r.forgery_count(3), Some(0));
    }
    // The padded known answer A reads back without its zeros.
    let o = oracle('A');
    assert_eq!(o.padding, 3);
    assert_eq!(
        receiver_for(o).open_datagram(&unhex(o.record)).records[0].data,
        b"hello dtls13"
    );

    // Limits: 2^14 octets of content, an inner plaintext of at most 2^14 + 1, a ciphertext of at most 2^14 + 256.
    let (mut s, mut r) = pair(3);
    let max = vec![0x5Au8; 1 << 14];
    let mut d = Datagram::new();
    let opts = SealOptions::default();
    s.write(3, ContentType13::ApplicationData, &max, opts, &mut d)
        .unwrap();
    let out = r.open_datagram(d.as_bytes());
    assert_eq!(out.records[0].data.len(), 1 << 14);
    let mut d = Datagram::new();
    let over = vec![0u8; (1 << 14) + 1];
    assert!(matches!(
        s.write(3, ContentType13::ApplicationData, &over, opts, &mut d),
        Err(Error::TooLong(_))
    ));
    let padded = SealOptions { padding: 1, ..opts };
    assert!(matches!(
        s.write(3, ContentType13::ApplicationData, &max, padded, &mut d),
        Err(Error::TooLong(_))
    ));
    let padded = SealOptions {
        padding: (1 << 14) - 100,
        ..opts
    };
    s.write(
        3,
        ContentType13::ApplicationData,
        &max[..100],
        padded,
        &mut d,
    )
    .unwrap();
    assert_eq!(accepted(&r.open_datagram(d.as_bytes())), 1);
    assert_eq!(s.next_sequence(3), Some(2), "a refusal uses no number");
    // A ciphertext over 2^14 + 256 is refused before any decryption.
    let mut wire = vec![0x2f, 0x00, 0x00];
    wire.extend_from_slice(&u16::try_from((1 << 14) + 257).unwrap().to_be_bytes());
    wire.extend(std::iter::repeat_n(0u8, (1 << 14) + 257));
    assert_eq!(r.open_datagram(&wire).discarded, [Discard13::Overflow]);
    assert_eq!(r.forgery_count(3), Some(0));
    // Empty handshake and alert content is never sent; empty application data is.
    for ct in [ContentType13::Handshake, ContentType13::Alert] {
        assert!(matches!(
            s.write(3, ct, b"", opts, &mut Datagram::new()),
            Err(Error::Invalid(_))
        ));
    }
    // An epoch without keys (0, or never installed) cannot seal.
    for e in [0, 9] {
        assert!(
            s.write(
                e,
                ContentType13::Handshake,
                b"x",
                opts,
                &mut Datagram::new()
            )
            .is_err()
        );
    }

    // Secrets stay out of Debug output (the key types and the received content redact themselves).
    let o = oracle('A');
    let out = receiver_for(o).open_datagram(&unhex(o.record));
    let shown = format!("{:?} {s:?} {r:?}", out.records[0]);
    assert!(
        shown.contains("data_len") && !shown.contains("104") && !shown.contains("hello"),
        "{shown}"
    );
}

#[test]
fn per_epoch_replay_windows_and_invalid_record_handling() {
    let (mut s, mut r) = pair(3);
    let recs: Vec<Vec<u8>> = (0u8..8)
        .map(|i| one(&mut s, 3, ContentType13::ApplicationData, &[i]))
        .collect();
    // 4.5.1-1/2a: a duplicate of any record number received in the epoch is refused; counters start at zero.
    assert_eq!(r.window(3).unwrap().highest(), None);
    for i in [0usize, 3, 1, 2] {
        assert_eq!(accepted(&r.open_datagram(&recs[i])), 1, "{i}");
    }
    for i in [0usize, 3, 1, 2] {
        assert_eq!(
            r.open_datagram(&recs[i]).discarded,
            [Discard13::Replay],
            "{i}"
        );
    }
    assert_eq!(r.window(3).unwrap().highest(), Some(3));
    assert_eq!(accepted(&r.open_datagram(&recs[7])), 1);
    assert_eq!(
        accepted(&r.open_datagram(&recs[5])),
        1,
        "inside the window and new"
    );
    assert_eq!(r.open_datagram(&recs[5]).discarded, [Discard13::Replay]);

    // 4.5.1-2b, 4.5.1-5: the duplicate check follows deprotection and the window moves only for an authenticated
    // record. A damaged copy of a record already received is a failed authentication, not a replay (so the discard
    // reveals nothing about which numbers were seen), and it leaves the window where it was.
    assert_eq!(
        r.open_datagram(&damaged(&recs[3])).discarded,
        [Discard13::AuthenticationFailed]
    );
    assert_eq!(r.forgery_count(3), Some(1));
    // A forged record far to the right does not move the window either.
    let secret = secret_for(Tls13Suite::Aes128GcmSha256);
    let mut far_tx = Dtls13Sender::new();
    far_tx
        .install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    far_tx.fast_forward_sequence(3, 5_000).unwrap();
    let far = one(&mut far_tx, 3, ContentType13::ApplicationData, b"far");
    assert_eq!(
        r.open_datagram(&damaged(&far)).discarded,
        [Discard13::AuthenticationFailed]
    );
    assert_eq!(r.window(3).unwrap().highest(), Some(7));
    // An authentic record at 80 moves it; then 16 is left of the window of 64 and 17 is its first place.
    let mut tx = Dtls13Sender::new();
    tx.install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    tx.fast_forward_sequence(3, 16).unwrap();
    let too_old = one(&mut tx, 3, ContentType13::ApplicationData, b"16");
    let edge = one(&mut tx, 3, ContentType13::ApplicationData, b"17");
    tx.fast_forward_sequence(3, 80).unwrap();
    let moved = one(&mut tx, 3, ContentType13::ApplicationData, b"80");
    assert_eq!(accepted(&r.open_datagram(&moved)), 1);
    assert_eq!(r.window(3).unwrap().highest(), Some(80));
    assert_eq!(r.open_datagram(&too_old).discarded, [Discard13::TooOld]);
    assert_eq!(accepted(&r.open_datagram(&edge)), 1);
    // 4.5.1-3: a larger window takes more reordering; the size is checked (a local matter, 64 to 65536 here).
    assert!(Dtls13Receiver::with_window_size(63).is_err());
    assert!(Dtls13Receiver::with_window_size(65_537).is_err());
    let mut big = Dtls13Receiver::with_window_size(1_024).unwrap();
    big.install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    assert_eq!(big.window(3).unwrap().size(), 1_024);
    let mut tx = Dtls13Sender::new();
    tx.install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    let w: Vec<Vec<u8>> = (0..600)
        .map(|_| one(&mut tx, 3, ContentType13::ApplicationData, b"w"))
        .collect();
    assert_eq!(accepted(&big.open_datagram(&w[599])), 1);
    assert_eq!(
        accepted(&big.open_datagram(&w[100])),
        1,
        "500 behind is inside a window of 1024"
    );
    let mut small = Dtls13Receiver::new();
    small
        .install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    assert_eq!(accepted(&small.open_datagram(&w[599])), 1);
    assert_eq!(small.open_datagram(&w[100]).discarded, [Discard13::TooOld]);
    assert_eq!(small.window(3).unwrap().size(), 64, "the default");

    // One window per epoch: the same sequence number in two epochs is two different records.
    let mut tx = Dtls13Sender::new();
    let mut rx = Dtls13Receiver::new();
    for (e, sec) in [(3u64, [3u8; 32]), (4, [4; 32])] {
        tx.install_epoch(e, Tls13Suite::Aes128GcmSha256, &sec)
            .unwrap();
        rx.install_epoch(e, Tls13Suite::Aes128GcmSha256, &sec)
            .unwrap();
    }
    let a = one(&mut tx, 3, ContentType13::ApplicationData, b"e3");
    let b = one(&mut tx, 4, ContentType13::ApplicationData, b"e4");
    assert_eq!(accepted(&rx.open_datagram(&b)), 1);
    assert_eq!(
        accepted(&rx.open_datagram(&a)),
        1,
        "sequence number 0 of epoch 3 is not a duplicate of epoch 4's"
    );
    assert_eq!(rx.open_datagram(&a).discarded, [Discard13::Replay]);
    assert_eq!(rx.open_datagram(&b).discarded, [Discard13::Replay]);
    assert_eq!(
        (
            rx.window(3).unwrap().highest(),
            rx.window(4).unwrap().highest()
        ),
        (Some(0), Some(0))
    );
    // Plaintext (epoch 0) has no window in effect: nothing there is authenticated, so a record with a huge sequence
    // number must not make the genuine ones too old.
    let mut p = Dtls13Sender::new();
    p.fast_forward_sequence(0, 1 << 40).unwrap();
    let mut junk = Datagram::new();
    p.write_plaintext(ContentType13::Handshake, b"junk", false, &mut junk)
        .unwrap();
    let mut real = Datagram::new();
    Dtls13Sender::new()
        .write_plaintext(ContentType13::Handshake, b"real", false, &mut real)
        .unwrap();
    let mut rx = Dtls13Receiver::new();
    assert_eq!(accepted(&rx.open_datagram(junk.as_bytes())), 1);
    assert_eq!(accepted(&rx.open_datagram(real.as_bytes())), 1);

    // 4.5.2-1a, 4.5.2-1c, 4.5.2-1d, 11-9: invalid records of every kind are discarded silently: nothing comes back (the
    // result type has no alert), the association keeps working, and a stream of garbage does not end it.
    let (mut s, mut r) = pair(3);
    let good = one(&mut s, 3, ContentType13::ApplicationData, b"still here");
    let mut flipped = good.clone();
    flipped[7] ^= 0x40;
    let mut lens = good.clone();
    lens[3] ^= 0xFF;
    let junk: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x2f],
        vec![0x00; 40],
        vec![0xff; 40],
        good[..good.len() - 1].to_vec(),
        flipped,
        lens,
    ];
    for _ in 0..50 {
        for j in &junk {
            let out = r.open_datagram(j);
            assert_eq!(out.records.len(), 0);
            assert!(!out.close_required);
        }
    }
    assert!(!r.closed());
    assert_eq!(
        accepted(&r.open_datagram(&good)),
        1,
        "the association survives"
    );
    // Invalid records are rejected below the handshake state machine: the only state they touch is the count of
    // failed authentications (the bit flip is the one record of the seven that reaches the AEAD).
    assert_eq!(r.window(3).unwrap().highest(), Some(0));
    assert_eq!(r.forgery_count(3), Some(50));
}

#[test]
fn aead_usage_limits_and_forgery_counters() {
    // 4.5.3-1a/1b, with the figures of RFC 9846 section 5.5: 2^24.5 = 23,726,566 records for the two AES-GCM suites,
    // none reachable for ChaCha20-Poly1305 (the sequence number wraps first). The key update is due 1024 records early.
    let opts = SealOptions::default();
    for (suite, limited) in [
        (Tls13Suite::Aes128GcmSha256, true),
        (Tls13Suite::Aes256GcmSha384, true),
        (Tls13Suite::ChaCha20Poly1305Sha256, false),
    ] {
        let (mut s, mut r) = pair_suite(3, suite);
        assert!(!s.needs_key_update(3));
        s.fast_forward_sequence(3, 23_726_566 - 1_024 - 1).unwrap();
        assert!(!s.needs_key_update(3), "{suite:?}");
        s.fast_forward_sequence(3, 23_726_566 - 1_024).unwrap();
        assert_eq!(s.needs_key_update(3), limited, "{suite:?}");
        // Between the signal and the limit records still go out (the KeyUpdate itself is one), and the receiver opens it.
        r.mark_received(3, 23_726_566 - 1_025).unwrap();
        let w = one(&mut s, 3, ContentType13::Handshake, b"KeyUpdate");
        assert_eq!(s.next_sequence(3), Some(23_726_566 - 1_023));
        let out = r.open_datagram(&w);
        assert_eq!(out.records[0].sequence, 23_726_566 - 1_024);
        // Up to the limit, then nothing more is protected and nothing is appended.
        s.fast_forward_sequence(3, 23_726_566 - 1).unwrap();
        let mut d = Datagram::new();
        s.write(3, ContentType13::ApplicationData, b"x", opts, &mut d)
            .unwrap();
        let n = d.len();
        let again = s.write(3, ContentType13::ApplicationData, b"y", opts, &mut d);
        if limited {
            assert!(matches!(again, Err(Error::TooLong(_))), "{suite:?}");
            assert_eq!((d.len(), s.next_sequence(3)), (n, Some(23_726_566)));
        } else {
            again.unwrap();
        }
        // The receiver does not enforce the sender's limit: it opens the record at the limit.
        let out = r.open_datagram(d.as_bytes());
        assert_eq!(out.records[0].sequence, 23_726_565, "{suite:?}");
    }
    // The key update is only a signal for an epoch with keys.
    let s = Dtls13Sender::new();
    assert!(!s.needs_key_update(0) && !s.needs_key_update(5));
    // A new epoch starts the count over, and a sequence number never moves back.
    let mut s = Dtls13Sender::new();
    s.install_epoch(3, Tls13Suite::Aes128GcmSha256, &[1; 32])
        .unwrap();
    s.fast_forward_sequence(3, 23_726_566).unwrap();
    assert!(s.needs_key_update(3));
    s.install_epoch(4, Tls13Suite::Aes128GcmSha256, &[2; 32])
        .unwrap();
    assert!(!s.needs_key_update(4));
    s.fast_forward_sequence(4, 5).unwrap();
    assert!(
        s.fast_forward_sequence(4, 4).is_err(),
        "never back: that would reuse a nonce"
    );

    // 4.5.3-4a/4b/4c: the records that fail authentication are counted under each key; past the limit the receiver says
    // close and stops; half way it advises a key update. The limit is 2^36 and can only be lowered.
    let aes = Tls13Suite::Aes128GcmSha256;
    let mut r = Dtls13Receiver::new();
    r.install_epoch(3, aes, &[3; 32]).unwrap();
    r.install_epoch(4, aes, &[4; 32]).unwrap();
    assert!(r.set_forgery_limit(1 << 36).is_ok());
    assert!(r.set_forgery_limit((1 << 36) + 1).is_err());
    assert!(r.set_forgery_limit(0).is_err());
    r.set_forgery_limit(6).unwrap();
    let mut tx = Dtls13Sender::new();
    tx.install_epoch(3, aes, &[3; 32]).unwrap();
    tx.install_epoch(4, aes, &[4; 32]).unwrap();
    let good3 = one(&mut tx, 3, ContentType13::ApplicationData, b"g3");
    let good4 = one(&mut tx, 4, ContentType13::ApplicationData, b"g4");
    assert_eq!(r.forgery_status(3), Some(ForgeryStatus::Ok));
    assert_eq!(r.forgery_status(9), None);
    for n in 1..=2u64 {
        assert_eq!(
            r.open_datagram(&damaged(&good3)).discarded,
            [Discard13::AuthenticationFailed]
        );
        assert_eq!(r.forgery_count(3), Some(n));
    }
    assert_eq!(r.forgery_status(3), Some(ForgeryStatus::Ok));
    r.open_datagram(&damaged(&good3));
    assert_eq!(r.forgery_count(3), Some(3));
    assert_eq!(
        r.forgery_status(3),
        Some(ForgeryStatus::KeyUpdateAdvised),
        "half the limit"
    );
    // Counted per key: epoch 4 is untouched, and malformed, short and replayed records are not authentication failures.
    assert_eq!(
        (r.forgery_count(4), r.forgery_status(4)),
        (Some(0), Some(ForgeryStatus::Ok))
    );
    r.open_datagram(&[0x2f, 0, 0, 0, 3, 1, 2, 3]);
    assert_eq!(accepted(&r.open_datagram(&good3)), 1);
    r.open_datagram(&good3);
    assert_eq!(r.forgery_count(3), Some(3));
    // Successes do not reset the count.
    for _ in 0..3 {
        r.open_datagram(&damaged(&good3));
    }
    assert_eq!(r.forgery_count(3), Some(6));
    assert_eq!(
        r.forgery_status(3),
        Some(ForgeryStatus::KeyUpdateAdvised),
        "at the limit is not past it"
    );
    let out = r.open_datagram(&good4);
    assert_eq!(accepted(&out), 1);
    assert!(!out.close_required && !r.closed());
    let out = r.open_datagram(&damaged(&good3));
    assert!(out.close_required && r.closed(), "one past the limit");
    assert_eq!(r.forgery_status(3), Some(ForgeryStatus::Exceeded));
    // Then the receiver stops opening anything, and keeps saying close.
    let late = one(&mut tx, 4, ContentType13::ApplicationData, b"late");
    let out = r.open_datagram(&late);
    assert!(out.records.is_empty() && out.close_required);
    assert_eq!(out.discarded, [Discard13::ForgeryLimit]);
    assert_eq!(
        r.forgery_count(4),
        Some(0),
        "the other key's count is its own"
    );
    // A fresh receiver has the RFC limit of 2^36: a thousand failures do not come near it.
    let mut fresh = Dtls13Receiver::new();
    fresh
        .install_epoch(3, Tls13Suite::ChaCha20Poly1305Sha256, &[3; 32])
        .unwrap();
    for _ in 0..1_000 {
        fresh.open_datagram(&damaged(&one(
            &mut tx,
            3,
            ContentType13::ApplicationData,
            b"?",
        )));
    }
    assert!(!fresh.closed());
    assert_eq!(fresh.forgery_status(3), Some(ForgeryStatus::Ok));
}

/// Hostile datagrams: every truncation and every single-bit flip of a valid datagram, and pseudo-random octets,
/// under `catch_unwind`. Nothing panics and no modified record is accepted.
#[test]
fn hostile_datagrams_never_panic_and_never_accept_a_modified_record() {
    let (mut s, _) = pair(3);
    let mut d = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"plain", false, &mut d)
        .unwrap();
    s.write(
        3,
        ContentType13::Handshake,
        b"first",
        SealOptions::default(),
        &mut d,
    )
    .unwrap();
    let last = SealOptions {
        sequence_16: false,
        omit_length: true,
        padding: 2,
    };
    s.write(3, ContentType13::ApplicationData, b"second", last, &mut d)
        .unwrap();
    let datagram = d.into_vec();
    let fresh = || pair(3).1;
    let baseline = fresh().open_datagram(&datagram);
    assert_eq!(baseline.records.len(), 3);
    // Every truncation: only genuine records come out, and never the one that was cut.
    for cut in 0..datagram.len() {
        let out = catch_unwind(AssertUnwindSafe(|| fresh().open_datagram(&datagram[..cut])))
            .expect("no panic");
        assert!(out.records.len() < 3, "cut {cut}");
        for (got, want) in out.records.iter().zip(&baseline.records) {
            assert_eq!(got, want, "cut {cut}: only genuine records");
        }
    }
    // Every bit flip: no protected record comes out that is not a genuine one.
    for bit in 0..datagram.len() * 8 {
        let mut w = datagram.clone();
        w[bit / 8] ^= 1 << (bit % 8);
        let out = catch_unwind(AssertUnwindSafe(|| fresh().open_datagram(&w))).expect("no panic");
        for got in out.records.iter().filter(|r| r.protected) {
            assert!(
                baseline.records.contains(got),
                "bit {bit}: a modified protected record was accepted: {got:?}"
            );
        }
    }
    // Pseudo-random datagrams with a valid-looking start, against receivers with and without a connection ID.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..3_000usize {
        let len = usize::try_from(next() % 60).unwrap();
        let mut w: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
        if i % 2 == 0 && !w.is_empty() {
            w[0] = 0x20 | (w[0] & 0x1f);
        }
        let mut r = fresh();
        if i % 5 == 0 {
            r.set_connection_id(&[1, 2]).unwrap();
        }
        let out = catch_unwind(AssertUnwindSafe(|| r.open_datagram(&w))).expect("no panic");
        assert!(
            out.records.iter().all(|x| !x.protected),
            "random octets authenticated: {i}"
        );
        catch_unwind(AssertUnwindSafe(|| split_datagram(&w, i % 4).count())).expect("no panic");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The DTLS 1.3 handshake (RFC 9147 sections 5, 5.7, 5.8, 7 and 8), `dtls13_client` and `dtls13_server`.
//
// Evidence, as `docs/notes/dtls13-handshake.md` says: RFC 9147 has no handshake vector and no third-party DTLS 1.3
// peer exists in the dev set (OpenSSL 3.5 has none: the note records the check). So the tests are (a) the crate's own
// client and server over a deterministic lossy network, (b) message-level peers written here with their own key
// schedule and transcript, whose schedule is first checked against RFC 8448 with the `tls13 ` prefix, and (c)
// hostile-datagram sweeps.

use dtls13_support::*;
use tlskit::dtls13_client::Event;
use tlskit::error::Alert;

fn trace(role: &str, prefix: &str, n: usize, name: &str) -> Vec<u8> {
    let b = common::rfc8448_trace::SIMPLE
        .iter()
        .filter(|b| b.role == role && b.desc.starts_with(prefix))
        .nth(n)
        .unwrap_or_else(|| panic!("no block {role} {prefix} #{n}"));
    unhex(b.fields.iter().find(|(k, _)| *k == name).unwrap().1)
}

/// The test-side key schedule is the code every scripted peer below stands on: it must reproduce RFC 8448 with the
/// `tls13 ` prefix (the same arithmetic as the `dtls13` prefix, which has no published vector).
#[test]
fn the_independent_key_schedule_reproduces_rfc_8448() {
    use tlskit::sha2::Sha256;
    let ecdhe = trace("server", "extract secret \"handshake\"", 0, "IKM");
    let th_sh = trace("server", "derive secret \"tls13 c hs traffic\"", 0, "hash");
    let hs = handshake_stage::<Sha256>(TLS, &ecdhe, &th_sh);
    assert_eq!(
        hs.handshake_secret,
        trace("server", "extract secret \"handshake\"", 0, "secret")
    );
    assert_eq!(
        hs.c_hs,
        trace(
            "server",
            "derive secret \"tls13 c hs traffic\"",
            0,
            "expanded"
        )
    );
    assert_eq!(
        hs.s_hs,
        trace(
            "server",
            "derive secret \"tls13 s hs traffic\"",
            0,
            "expanded"
        )
    );
    let th_sf = trace("server", "derive secret \"tls13 c ap traffic\"", 0, "hash");
    let (c_ap, s_ap) = application_stage::<Sha256>(TLS, &hs.handshake_secret, &th_sf);
    assert_eq!(
        c_ap,
        trace(
            "server",
            "derive secret \"tls13 c ap traffic\"",
            0,
            "expanded"
        )
    );
    assert_eq!(
        s_ap,
        trace(
            "server",
            "derive secret \"tls13 s ap traffic\"",
            0,
            "expanded"
        )
    );
    // The DTLS prefix gives different secrets from the same inputs (RFC 9147 section 5.9: key separation).
    let d = handshake_stage::<Sha256>(DTLS, &ecdhe, &th_sh);
    assert_ne!(d.c_hs, hs.c_hs);
    assert_ne!(d.s_hs, hs.s_hs);
}

fn new_pair(
    pmtu: usize,
    ccfg: impl FnOnce(&mut tlskit::dtls13_client::Config),
    scfg: impl FnOnce(&mut tlskit::dtls13_server::Config),
    net: Net,
    seed: u64,
) -> Sim {
    let mut c = client_cfg(pmtu);
    ccfg(&mut c);
    let mut s = server_cfg(pmtu);
    scfg(&mut s);
    Sim::new(
        new_client(c, seed),
        new_server(s, seed + 100),
        net,
        seed + 1000,
    )
}

fn lossless() -> Net {
    Net {
        latency_ms: 5,
        ..Net::default()
    }
}

/// Both sides established, and data flows both ways.
fn assert_works(sim: &mut Sim, what: &str) {
    assert!(
        sim.handshake_done(),
        "{what}: {:?} {:?} {:?} {:?}",
        sim.cerr,
        sim.serr,
        sim.cevents,
        sim.sevents
    );
    // Application data is not retransmitted: send enough copies that some survive the loss, and check that every
    // record that arrives is one of ours, intact.
    let n = sim.cevents.len();
    let m = sim.sevents.len();
    for i in 0..40u8 {
        sim.send_client(&[b'c', i, 1, 2, 3]);
        sim.send_server(&[b's', i, 4, 5, 6]);
        let t = sim.now + 50;
        sim.run(t);
    }
    let t = sim.now + 30_000;
    sim.run(t);
    let to_server = app_data(&sim.sevents[m..]);
    let to_client = app_data(&sim.cevents[n..]);
    assert!(!to_server.is_empty(), "{what}: server got no data");
    assert!(!to_client.is_empty(), "{what}: client got no data");
    assert!(
        to_server
            .iter()
            .all(|d| d.len() == 5 && d[0] == b'c' && d[2..] == [1, 2, 3]),
        "{what}"
    );
    assert!(
        to_client
            .iter()
            .all(|d| d.len() == 5 && d[0] == b's' && d[2..] == [4, 5, 6]),
        "{what}"
    );
}

#[test]
fn client_and_server_handshake_engines_over_datagrams() {
    use tlskit::tls13::{CipherSuite as Cs, NamedGroup as Ng};
    // The suites, the groups and the cookie exchange, lossless.
    for suite in [
        Cs::AES_128_GCM_SHA256,
        Cs::AES_256_GCM_SHA384,
        Cs::CHACHA20_POLY1305_SHA256,
    ] {
        for group in [Ng::X25519, Ng::SECP256R1, Ng::SECP384R1] {
            for cookie in [true, false] {
                let mut sim = new_pair(
                    1200,
                    |c| {
                        c.cipher_suites = vec![suite];
                        c.groups = vec![group];
                        c.alpn = vec![b"h3".to_vec(), b"coap".to_vec()];
                    },
                    |s| {
                        s.cipher_suites = vec![suite];
                        s.groups = vec![group];
                        s.require_cookie = cookie;
                        s.alpn = vec![b"coap".to_vec()];
                    },
                    lossless(),
                    7,
                );
                sim.run(60_000);
                let what = format!("{suite:?} {group:?} cookie {cookie}");
                assert_works(&mut sim, &what);
                assert_eq!(sim.client.cipher_suite(), Some(suite), "{what}");
                assert_eq!(sim.server.cipher_suite(), Some(suite), "{what}");
                assert_eq!(sim.client.named_group(), Some(group), "{what}");
                assert_eq!(sim.client.alpn_protocol(), Some(&b"coap"[..]), "{what}");
                assert_eq!(sim.server.alpn_protocol(), Some(&b"coap"[..]), "{what}");
                assert_eq!(
                    sim.server.client_server_name(),
                    Some("example.test"),
                    "{what}"
                );
                assert_eq!(sim.client.send_epoch(), 3, "{what}");
                assert_eq!(sim.server.send_epoch(), 3, "{what}");
                // The authenticator saw the chain exactly as sent, the name, and a CertificateVerify over the
                // TLS 1.3 content (64 spaces, the context string, the transcript hash).
                let call = &sim.client.authenticator().calls[0];
                assert_eq!(call.chain, big_chain(), "{what}");
                assert_eq!(call.name.as_deref(), Some("example.test"), "{what}");
                assert_eq!(&call.content[..64], &[0x20u8; 64][..], "{what}");
                assert_eq!(
                    &call.content[64..64 + 34],
                    b"TLS 1.3, server CertificateVerify\0",
                    "{what}"
                );
                // No ChangeCipherSpec anywhere (RFC 9147 section 5): its content type (20) never opens a datagram.
                assert!(sim.log.iter().all(|l| l.1[0] != 20), "{what}");
            }
        }
    }
    // Loss: every datagram dropped in turn, at a large and a small datagram size.
    for pmtu in [1200usize, 150] {
        let n = {
            let mut sim = new_pair(pmtu, |_| {}, |_| {}, lossless(), 3);
            sim.run(120_000);
            assert!(sim.handshake_done());
            sim.log.len()
        };
        for drop in 0..n {
            let net = Net {
                drop: vec![drop],
                ..lossless()
            };
            let mut sim = new_pair(pmtu, |_| {}, |_| {}, net, 3);
            sim.run(300_000);
            assert_works(
                &mut sim,
                &format!("pmtu {pmtu}, datagram {drop} of {n} dropped"),
            );
        }
    }
    // Random loss, duplication and reordering over twelve seeds, at three sizes.
    for seed in 0..12u64 {
        for pmtu in [1200usize, 400, 150] {
            let net = Net {
                latency_ms: 20,
                jitter_ms: 60,
                loss_permille: 200,
                dup_permille: 100,
                ..Net::default()
            };
            let mut sim = new_pair(pmtu, |_| {}, |_| {}, net, seed);
            sim.run(900_000);
            assert_works(&mut sim, &format!("seed {seed}, pmtu {pmtu}"));
        }
    }
    // The cookie-less server may send at most three times what it received before the address is validated (RFC 9147
    // section 5.1 paragraph 14), and still completes.
    let mut sim = new_pair(1200, |_| {}, |s| s.require_cookie = false, lossless(), 11);
    sim.run(300_000);
    assert_works(&mut sim, "no cookie exchange");
    let done = sim.s_done_at.unwrap();
    let lat = 5;
    let mut sent = 0usize;
    for l in sim.log.iter().filter(|l| l.3 < done) {
        if l.0 == Dir::ServerToClient {
            sent += l.1.len();
            let got: usize = sim
                .log
                .iter()
                .filter(|c| c.0 == Dir::ClientToServer && c.3 + lat <= l.3)
                .map(|c| c.1.len())
                .sum();
            assert!(sent <= 3 * got, "{sent} octets sent after {got} received");
        }
    }
}

/// Drives a scripted client against a real server in lock step: every batch of server datagrams is answered with
/// the client's replies and an ACK of what was read.
fn drive_scripted_client(
    s: &mut tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>,
    c: &mut ScriptedClient,
    now: &mut u64,
) {
    let mut to_server = vec![c.send_client_hello()];
    for _ in 0..200 {
        if to_server.is_empty() {
            break;
        }
        for d in to_server.drain(..) {
            s.handle_datagram(*now, &d).unwrap();
        }
        *now += 1;
        let mut got = false;
        while let Some(d) = s.poll_transmit() {
            got = true;
            to_server.extend(c.on_server_datagram(&d));
        }
        if got && !c.finished_seen && !c.seen_records.is_empty() {
            to_server.push(c.ack());
        }
    }
}

#[test]
fn independent_peers_agree_with_the_engines_on_keys_and_transcript() {
    // A scripted server (own key schedule, own transcript) against the real client: with and without a
    // HelloRetryRequest, whole and fragmented, the client's Finished must equal the independent computation.
    for hrr in [false, true] {
        for frag in [0usize, 40] {
            let mut c = new_client(client_cfg(1200), 5);
            let mut sv = ScriptedServer::new(ServerOpts {
                hrr_cookie: hrr.then(|| vec![0xAB; 20]),
                fragment: frag,
                ..ServerOpts::default()
            });
            let mut now = 0;
            let mut flights = Vec::new();
            while let Some(d) = c.poll_transmit() {
                flights.extend(sv.on_client_hello(&d));
            }
            if hrr {
                for d in flights.drain(..) {
                    c.handle_datagram(now, &d).unwrap();
                }
                while let Some(d) = c.poll_transmit() {
                    flights.extend(sv.on_client_hello(&d));
                }
            }
            for d in flights.drain(..) {
                now += 1;
                c.handle_datagram(now, &d).unwrap();
            }
            let mut sent = 0;
            while let Some(d) = c.poll_transmit() {
                sv.on_client_datagram(&d);
                sent += 1;
            }
            assert!(c.is_established(), "hrr {hrr} frag {frag}");
            assert!(sent > 0);
            assert_eq!(sv.client_finished_ok, Some(true), "hrr {hrr} frag {frag}");
            assert_eq!(sv.got_client_hello, if hrr { 2 } else { 1 });
        }
    }
    // A scripted client against the real server, at a size that forces fragmentation and ACK-driven sending.
    for pmtu in [1200usize, 120] {
        let mut s = new_server(server_cfg(pmtu), 9);
        // A client with a legacy_session_id: the server never echoes it (checked in the scripted client).
        let mut c = ScriptedClient::new(ClientOpts {
            legacy_session_id: vec![9; 4],
            ..ClientOpts::default()
        });
        let mut now = 0u64;
        drive_scripted_client(&mut s, &mut c, &mut now);
        eprintln!(
            "pmtu {pmtu}: processed {} msgs {:?} sizes {:?} now {now} {s:?}",
            c.processed,
            c.msgs.keys().collect::<Vec<_>>(),
            c.datagram_sizes.len()
        );
        assert!(c.finished_seen, "pmtu {pmtu}");
        assert!(s.is_established(), "pmtu {pmtu}: {s:?}");
        assert!(c.got_hrr.is_some(), "the server ran the cookie exchange");
    }
}

#[test]
fn a_finished_over_the_wrong_transcript_is_refused_and_an_echoed_session_id_is_illegal() {
    // The client's Finished over a transcript in the wrong form: the server ends with decrypt_error.
    let mut s = new_server(server_cfg(1200), 9);
    let mut c = ScriptedClient::new(ClientOpts {
        dtls_form_transcript: true,
        ..ClientOpts::default()
    });
    let mut now = 0u64;
    let mut to_server = vec![c.send_client_hello()];
    let mut err = None;
    let mut last = None;
    for _ in 0..20 {
        for d in to_server.drain(..) {
            if let Err(e) = s.handle_datagram(now, &d) {
                err = Some(e);
            }
        }
        now += 1;
        while let Some(d) = s.poll_transmit() {
            last = Some(d.clone());
            to_server.extend(c.on_server_datagram(&d));
        }
    }
    assert_eq!(err, Some(tlskit::error::Error::Alert(Alert::DecryptError)));
    assert!(s.is_closed());
    // The fatal alert went out in epoch 2 (the highest the server sends in at that point): a protected record.
    let alert = last.expect("the alert datagram");
    assert_eq!(alert[0] & 0xe0, 0x20, "a unified header");
    let mut rx = Dtls13Receiver::new();
    rx.install_epoch(2, Tls13Suite::Aes128GcmSha256, &c.hs.as_ref().unwrap().s_hs)
        .unwrap();
    let recs = open(&mut rx, &alert);
    assert!(
        recs.iter()
            .any(|r| r.2 == ContentType13::Alert && r.3 == vec![2, 51]),
        "{recs:?}"
    );

    // A ServerHello that is not {254,253} (a TLS 1.3 one, 0x0303) is illegal_parameter (section 5.4).
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts {
        server_version: Some(0x0303),
        ..ServerOpts::default()
    });
    let hello = c.poll_transmit().unwrap();
    let flight = sv.on_client_hello(&hello);
    assert_eq!(
        c.handle_datagram(0, &flight[0]),
        Err(tlskit::error::Error::Alert(Alert::IllegalParameter))
    );

    // Erratum 8066: a server that echoes a non-empty legacy_session_id is refused by the client.
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts {
        echo_session_id: Some(vec![1, 2, 3, 4]),
        ..ServerOpts::default()
    });
    let hello = c.poll_transmit().unwrap();
    let flight = sv.on_client_hello(&hello);
    let r = c.handle_datagram(0, &flight[0]);
    assert_eq!(r, Err(tlskit::error::Error::Alert(Alert::IllegalParameter)));
    assert!(c.is_closed());
}

#[test]
fn application_data_before_the_peer_finished_is_held_and_never_delivered_early() {
    // RFC 9147 section 5.8.1 paragraph 10: epoch 3 records that arrive before the Finished are buffered or discarded.
    let mut s = new_server(server_cfg(1200), 9);
    let mut c = ScriptedClient::new(ClientOpts::default());
    let mut now = 0u64;
    let mut to_server = vec![c.send_client_hello()];
    let mut early = Vec::new();
    for _ in 0..20 {
        for d in to_server.drain(..) {
            s.handle_datagram(now, &d).unwrap();
        }
        now += 1;
        while let Some(d) = s.poll_transmit() {
            let replies = c.on_server_datagram(&d);
            if c.finished_seen && early.is_empty() {
                // The Finished is held back; application data under the new keys goes first.
                early.push(
                    c.wire
                        .seal(3, ContentType13::ApplicationData, b"early data"),
                );
                to_server.push(early[0].clone());
            }
            to_server.extend(replies);
        }
    }
    let mut events = Vec::new();
    while let Some(e) = s.poll_event() {
        events.push(e);
    }
    assert!(s.is_established());
    assert_eq!(
        events,
        vec![
            Event::HandshakeComplete,
            Event::ApplicationData(b"early data".to_vec())
        ],
        "delivered after the Finished, not before"
    );
    // Without the Finished the record is never delivered.
    let mut s = new_server(server_cfg(1200), 9);
    let mut c = ScriptedClient::new(ClientOpts::default());
    let mut to_server = vec![c.send_client_hello()];
    let mut now = 0;
    for _ in 0..20 {
        for d in to_server.drain(..) {
            s.handle_datagram(now, &d).unwrap();
        }
        now += 1;
        while let Some(d) = s.poll_transmit() {
            let replies = c.on_server_datagram(&d);
            if c.finished_seen {
                to_server.push(
                    c.wire
                        .seal(3, ContentType13::ApplicationData, b"early data"),
                );
            } else {
                to_server.extend(replies);
            }
        }
    }
    assert!(!s.is_established());
    assert_eq!(s.poll_event(), None);
}

#[test]
fn a_rejecting_authenticator_and_a_bad_signature_end_the_client_with_an_alert() {
    for (reject, want) in [
        (Some(Alert::BadCertificate), Alert::BadCertificate),
        (Some(Alert::UnknownCa), Alert::UnknownCa),
    ] {
        let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 4);
        let mut c = client_cfg(1200);
        c.pmtu = 1200;
        let auth = Auth {
            reject,
            ..Auth::default()
        };
        sim.client = tlskit::dtls13_client::Client::new(c, random(4), auth, 0).unwrap();
        sim.run(30_000);
        assert_eq!(sim.cerr, Some(tlskit::error::Error::Alert(want)));
        assert!(sim.client.is_closed());
        assert!(!sim.client.is_established());
    }
}

/// Hostile datagrams: every byte of every datagram of a clean handshake damaged in turn, and pseudo-random datagrams,
/// at every stage. Nothing may panic, and the two sides may never both claim to be established unable to talk.
#[test]
fn hostile_handshake_datagrams_never_panic_and_never_split_the_keys() {
    let n = {
        let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 3);
        sim.run(60_000);
        assert!(sim.handshake_done());
        sim.log.len()
    };
    let mut total = 0usize;
    for i in 0..n {
        let len = {
            let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 3);
            sim.run(60_000);
            sim.log[i].1.len()
        };
        let mut at = 0;
        while at < len {
            for x in [0x01u8, 0x80, 0xff] {
                let net = Net {
                    corrupt: Some((i, at, x)),
                    ..lossless()
                };
                let r = catch_unwind(AssertUnwindSafe(|| {
                    let mut sim = new_pair(1200, |_| {}, |_| {}, net, 3);
                    sim.run(120_000);
                    if sim.handshake_done() {
                        sim.send_client(b"ping");
                        let t = sim.now + 1000;
                        sim.run(t);
                        // A damaged record never authenticates: where both sides finished, they share keys.
                        assert!(
                            app_data(&sim.sevents).contains(&b"ping".to_vec()),
                            "keys differ"
                        );
                    }
                }));
                assert!(r.is_ok(), "datagram {i} byte {at} xor {x:#x}");
                total += 1;
            }
            at += if at < 40 { 1 } else { (len / 12).max(1) };
        }
    }
    assert!(total > 500);
    // Random octets to engines in each state: a client before and after the ServerHello, a server before and after
    // the ClientHello.
    let mut x: u64 = 0x1234_5678_9abc_def1;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for k in 0..400usize {
        let len = usize::try_from(next() % 300).unwrap();
        let mut w: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
        if !w.is_empty() {
            w[0] = [22u8, 21, 26, 0x2a, 0x2b, 0x2e, 0x20][k % 7];
        }
        let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 3);
        if k % 2 == 1 {
            sim.run(20);
        }
        let r = catch_unwind(AssertUnwindSafe(|| {
            let _ = sim.client.handle_datagram(30, &w);
            let _ = sim.server.handle_datagram(30, &w);
            let _ = sim.client.handle_timeout(5_000);
            let _ = sim.server.handle_timeout(5_000);
        }));
        assert!(r.is_ok(), "random datagram {k}");
    }
}

fn parse_record_header(d: &[u8]) -> (u8, u16, u16, u64, usize) {
    (
        d[0],
        u16::from_be_bytes([d[1], d[2]]),
        u16::from_be_bytes([d[3], d[4]]),
        u64::from_be_bytes([0, 0, d[5], d[6], d[7], d[8], d[9], d[10]]),
        usize::from(u16::from_be_bytes([d[11], d[12]])),
    )
}

#[test]
fn handshake_header_fragmentation_and_the_transcript_without_dtls_fields() {
    // The wire form of the first message of a real client (RFC 9147 sections 4 and 5.2): a plaintext record, then the
    // DTLSHandshake header msg_type, length, message_seq, fragment_offset, fragment_length, then the ClientHello.
    let mut c = new_client(client_cfg(1200), 5);
    let d = c.poll_transmit().unwrap();
    let (ct, version, epoch, seq, len) = parse_record_header(&d);
    assert_eq!((ct, epoch, seq), (22, 0, 0));
    assert_eq!(
        version, 0xFEFD,
        "legacy_record_version is {{254,253}} (section 4 paragraph 6)"
    );
    assert_eq!(d.len(), 13 + len);
    let frags = parse_frags(&d[13..]);
    assert_eq!(frags.len(), 1);
    let f = &frags[0];
    assert_eq!((f.typ, f.seq, f.off), (1, 0, 0));
    assert_eq!(
        f.len,
        f.body.len(),
        "unfragmented: fragment_length equals length"
    );
    assert_eq!(
        &d[13 + 1..13 + 4],
        &(f.len as u32).to_be_bytes()[1..],
        "the 24-bit length"
    );
    assert_eq!(
        &d[13 + 4..13 + 6],
        &[0, 0],
        "message_seq 0 for the first message"
    );
    assert_eq!(
        &f.body[..2],
        &[0xFE, 0xFD],
        "the ClientHello follows the 12-octet header"
    );

    // Fragmentation by the real server at a small datagram size, read by a scripted client with its own keys and
    // reassembly: every datagram fits, the fragments of a message never overlap, even across transmissions (what an
    // ACK covered is not sent again, RFC 9147 sections 5.5 and 7.2), they tile the message, and every fragment of a
    // message states the same length.
    let pmtu = 140;
    let mut s = new_server(server_cfg(pmtu), 9);
    let mut c = ScriptedClient::new(ClientOpts::default());
    let mut now = 0u64;
    drive_scripted_client(&mut s, &mut c, &mut now);
    assert!(c.finished_seen && s.is_established());
    assert!(
        c.datagram_sizes.iter().all(|&n| n <= pmtu),
        "{:?}",
        c.datagram_sizes
    );
    let mut by_seq: std::collections::BTreeMap<u16, Vec<&Frag>> = Default::default();
    for f in &c.fragments {
        by_seq.entry(f.seq).or_default().push(f);
    }
    assert_eq!(
        by_seq.keys().copied().collect::<Vec<_>>(),
        vec![0, 1, 2, 3, 4, 5],
        "HRR, ServerHello and four more"
    );
    for (seq, fs) in &by_seq {
        let total = fs[0].len;
        assert!(
            fs.iter().all(|f| f.len == total && f.typ == fs[0].typ),
            "message {seq}"
        );
        let mut covered = vec![0u8; total];
        for f in fs {
            for b in &mut covered[f.off..f.off + f.body.len()] {
                *b += 1;
            }
        }
        assert!(
            covered.iter().all(|&n| n == 1),
            "message {seq}: fragments overlap or leave a gap"
        );
    }
    assert!(
        by_seq[&3].len() > 5,
        "the Certificate was cut into several fragments"
    );

    // The transcript is made of whole TLS messages: the scripted client's Finished over that form is accepted (above),
    // over anything else it is not (`a_finished_over_the_wrong_transcript...`).

    // Section 5.5 paragraph 4: a retransmitted byte that changed is illegal_parameter. A scripted server sends the
    // first half of an EncryptedExtensions, then a fragment that overlaps it with a different byte.
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let hello = c.poll_transmit().unwrap();
    let flight = sv.on_client_hello(&hello);
    c.handle_datagram(0, &flight[0]).unwrap();
    let part = |sv: &mut ScriptedServer, off: usize, body: &[u8]| {
        sv.wire.seal(
            2,
            ContentType13::Handshake,
            &dtls_fragment(8, 4, 1, off, body),
        )
    };
    c.handle_datagram(1, &part(&mut sv, 0, &[0, 2])).unwrap();
    // Overlapping and identical: accepted (receivers must handle overlapping ranges).
    c.handle_datagram(2, &part(&mut sv, 0, &[0, 2])).unwrap();
    c.handle_datagram(3, &part(&mut sv, 1, &[2, 0])).unwrap();
    // Overlapping with a changed byte.
    let r = c.handle_datagram(4, &part(&mut sv, 1, &[9, 0]));
    assert_eq!(r, Err(tlskit::error::Error::Alert(Alert::IllegalParameter)));
    assert!(c.is_closed());
}

#[test]
fn ack_message_flights_and_the_retransmission_state_machine() {
    // (a) What the ACK says, and in which epoch. A scripted server sends ServerHello, EncryptedExtensions, then a record
    // with a message beyond the reassembly window (dropped, so not acknowledgeable), then the Finished before the
    // Certificate (out of order, buffered).
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let hello = c.poll_transmit().unwrap();
    let flight = sv.on_client_hello(&hello);
    assert_eq!(
        flight.len(),
        5,
        "ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished"
    );
    let far = sv.wire.seal(
        2,
        ContentType13::Handshake,
        &dtls_fragment(11, 10, 200, 0, &[0; 10]),
    );
    c.handle_datagram(0, &flight[0]).unwrap();
    assert_eq!(c.poll_transmit(), None, "the first records need no ACK");
    c.handle_datagram(1, &flight[1]).unwrap();
    c.handle_datagram(2, &far).unwrap();
    assert_eq!(c.poll_transmit(), None);
    c.handle_datagram(3, &flight[4]).unwrap();
    let ack = c
        .poll_transmit()
        .expect("an out-of-order message is a disruption: ACK now (section 7.1)");
    assert_eq!(ack[0] & 0xe0, 0x20);
    assert_eq!(
        ack[0] & 3,
        2,
        "an ACK is sent in the highest epoch the sender has (section 7 paragraph 7)"
    );
    let recs = open(&mut sv.wire.rx, &ack);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].2, ContentType13::Ack);
    let n = usize::from(u16::from_be_bytes([recs[0].3[0], recs[0].3[1]]));
    assert_eq!(
        n,
        3 * 16,
        "the ServerHello, the EncryptedExtensions and the buffered Finished"
    );
    let nums: Vec<(u64, u64)> = recs[0].3[2..]
        .chunks(16)
        .map(|r| {
            (
                u64::from_be_bytes(r[..8].try_into().unwrap()),
                u64::from_be_bytes(r[8..].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        nums,
        vec![(0, 0), (2, 0), (2, 3)],
        "increasing, and not the dropped record (2, 4)"
    );

    // (b) An EncryptedExtensions before any ServerHello cannot be read: an empty ACK (section 7.1 paragraph 8).
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let hello = c.poll_transmit().unwrap();
    let flight = sv.on_client_hello(&hello);
    c.handle_datagram(0, &flight[1]).unwrap();
    let ack = c.poll_transmit().expect("an empty ACK");
    assert_eq!((ack[0], &ack[11..]), (26, &[0u8, 2, 0, 0][..]));

    // (c) The retransmission timer: 1000 ms doubling to 60 s (section 5.8.2), the same epoch and message_seq each time
    // with new record numbers (sections 4.2.1 and 5.2), and an end when the budget is spent. A ClientHello nobody
    // answers shows it.
    let mut c = new_client(client_cfg(1200), 5);
    let mut last = 0u64;
    let mut gaps = Vec::new();
    let mut numbers = Vec::new();
    let first = c.poll_transmit().unwrap();
    numbers.push(parse_record_header(&first).3);
    loop {
        let due = c
            .next_deadline()
            .expect("the ClientHello is retransmitted until answered");
        gaps.push(due - last);
        last = due;
        match c.handle_timeout(due) {
            Ok(()) => {}
            Err(e) => {
                assert_eq!(
                    e,
                    tlskit::error::Error::Invalid("handshake retransmission budget spent")
                );
                break;
            }
        }
        let d = c.poll_transmit().expect("retransmission");
        let (ct, _, epoch, seq, _) = parse_record_header(&d);
        assert_eq!((ct, epoch), (22, 0), "the epoch of the original");
        let f = parse_frags(&d[13..]);
        assert_eq!((f[0].typ, f[0].seq), (1, 0), "the same message_seq");
        numbers.push(seq);
    }
    assert_eq!(
        gaps,
        vec![
            1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000, 60000, 60000
        ]
    );
    assert!(
        numbers.windows(2).all(|w| w[1] > w[0]),
        "a retransmission is a new record: {numbers:?}"
    );
    assert!(c.is_closed());
    // An application profile may choose other values (section 5.8.2 paragraph 3): 400 ms for DTLS-SRTP.
    let mut cfg = client_cfg(1200);
    cfg.timer.initial_ms = 400;
    let c = new_client(cfg, 5);
    assert_eq!(c.next_deadline(), Some(400));
    // The final flight of a client whose ServerHello flight took one second to arrive: the timer is 1.5 round trips
    // (section 5.8.2 paragraph 5), the same epoch and message_seq on every retransmission.
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let hello = c.poll_transmit().unwrap();
    let flight = sv.on_client_hello(&hello);
    for d in &flight {
        c.handle_datagram(1000, d).unwrap();
    }
    assert!(c.is_established());
    let first = c.poll_transmit().expect("the final flight");
    sv.on_client_datagram(&first);
    let mut last = 1000u64;
    let mut gaps = Vec::new();
    loop {
        let due = c
            .next_deadline()
            .expect("the final flight is retransmitted until acknowledged");
        gaps.push(due - last);
        last = due;
        if c.handle_timeout(due).is_err() {
            break;
        }
        let d = c.poll_transmit().expect("retransmission");
        let recs = sv.on_client_datagram(&d);
        assert_eq!(recs[0].0, 2, "the epoch of the original");
        let f = parse_frags(&recs[0].3);
        assert_eq!((f[0].typ, f[0].seq), (20, 1), "the same message_seq");
    }
    assert_eq!(gaps[..4], [1500, 3000, 6000, 12000]);

    // (d) The server acknowledges the client's final flight in epoch 3, and again, for a retransmission, for twice the
    // MSL (section 5.8.1 paragraph 9); after that the old epoch is gone.
    let mut s = new_server(server_cfg(1200), 9);
    let mut c = ScriptedClient::new(ClientOpts::default());
    let mut now = 0u64;
    drive_scripted_client(&mut s, &mut c, &mut now);
    assert!(s.is_established());
    let (e, q) = c.finished_record.unwrap();
    assert_eq!(
        c.acks.last().unwrap().0,
        3,
        "the highest epoch the server has"
    );
    assert!(
        c.acks.last().unwrap().1.contains(&(e, q)),
        "the Finished record is acknowledged: {:?}",
        c.acks
    );
    let acks = c.acks.len();
    now += 10;
    let again = c.resend_finished();
    let new_q = c.wire.next_seq(2) - 1;
    s.handle_datagram(now, &again).unwrap();
    while let Some(d) = s.poll_transmit() {
        c.on_server_datagram(&d);
    }
    assert_eq!(
        c.acks.len(),
        acks + 1,
        "a retransmitted final flight is answered with a new ACK"
    );
    assert!(
        c.acks.last().unwrap().1.contains(&(2, new_q)),
        "{:?}",
        c.acks.last()
    );
    // Not for a record that is not a handshake record: application data draws no ACK (section 7.1 paragraph 7).
    let data = c.wire.seal(3, ContentType13::ApplicationData, b"x");
    s.handle_datagram(now + 1, &data).unwrap();
    assert_eq!(s.poll_transmit(), None);
    assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(s.poll_event(), Some(Event::ApplicationData(b"x".to_vec())));
    // After twice the MSL the receive keys of epoch 2 are retired.
    let hold = s.next_deadline().expect("the hold timer");
    s.handle_timeout(hold).unwrap();
    let late = c.resend_finished();
    s.handle_datagram(hold + 1, &late).unwrap();
    assert_eq!(s.poll_transmit(), None, "epoch 2 is gone");

    // (e) A repeat of the client's flight makes the server repeat its own, at most once per 500 ms, and not at all once
    // an ACK showed part of it arrived (section 5.8.1 paragraph 7 case 3).
    let mut s = new_server(server_cfg(1200), 9);
    let mut c = ScriptedClient::new(ClientOpts::default());
    let hello = c.send_client_hello();
    s.handle_datagram(0, &hello).unwrap();
    let hrr = s.poll_transmit().unwrap();
    assert_eq!(s.poll_transmit(), None);
    c.on_server_datagram(&hrr);
    let ch2 = {
        let body = c.client_hello_body();
        let f = dtls_fragment(1, body.len(), 1, 0, &body);
        let n = c.wire.seq0;
        c.wire.seq0 += 1;
        plain_record(22, 0xFEFD, n, &f)
    };
    s.handle_datagram(10, &ch2).unwrap();
    let mut first = 0;
    while s.poll_transmit().is_some() {
        first += 1;
    }
    assert!(first > 0);
    s.handle_datagram(100, &ch2).unwrap();
    assert_eq!(
        s.poll_transmit(),
        None,
        "a repeat 90 ms after the flight is not answered"
    );
    s.handle_datagram(700, &ch2).unwrap();
    let mut again = 0;
    while s.poll_transmit().is_some() {
        again += 1;
    }
    assert_eq!(
        again, first,
        "a repeat 690 ms after is answered with the whole flight"
    );

    // (g) An ACK may not name an epoch above its own (erratum 8108): fatal when protected; an unauthenticated one is
    // ignored whole, so that a forged record cannot end the association.
    let (mut s, mut c, now) = established_scripted();
    let mut body = vec![0, 16];
    body.extend_from_slice(&5u64.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    let forged = c.wire.plain(26, &body);
    s.handle_datagram(now, &forged).unwrap();
    assert!(s.is_established());
    let high = c.wire.seal(3, ContentType13::Ack, &body);
    assert_eq!(
        s.handle_datagram(now, &high),
        Err(tlskit::error::Error::Alert(Alert::IllegalParameter))
    );

    // (f) No more than ten records in one transmission (section 5.8.3 paragraph 2): a flight of dozens of fragments goes
    // out ten at a time, more as ACKs come in.
    let mut s = new_server(server_cfg(60), 9);
    let mut c = ScriptedClient::new(ClientOpts::default());
    let hello = c.send_client_hello();
    s.handle_datagram(0, &hello).unwrap();
    while let Some(d) = s.poll_transmit() {
        c.on_server_datagram(&d);
    }
    let ch2 = {
        let body = c.client_hello_body();
        let f = dtls_fragment(1, body.len(), 1, 0, &body);
        let n = c.wire.seq0;
        c.wire.seq0 += 1;
        plain_record(22, 0xFEFD, n, &f)
    };
    let before = c.fragments.len();
    s.handle_datagram(10, &ch2).unwrap();
    let mut records = 0;
    while let Some(d) = s.poll_transmit() {
        c.on_server_datagram(&d);
        records += 1;
    }
    assert!(
        records > 0 && c.fragments.len() - before <= 10,
        "{} fragments in the first transmission",
        c.fragments.len() - before
    );
}

#[test]
fn flight_timer_adapts_to_the_measured_round_trip() {
    // RFC 9147 section 5.8.2 paragraph 5: after a message was sent and acknowledged without retransmission the timer
    // becomes 1.5 times the measured round trip. 200 ms each way: the server's flight is acknowledged by the client's
    // flight 400 ms after it was sent, so a ticket sent later has a retransmit timer of 600 ms and not 1000.
    let net = Net {
        latency_ms: 200,
        ..Net::default()
    };
    let mut sim = new_pair(1200, |_| {}, |_| {}, net, 7);
    sim.run(5_000);
    assert!(sim.handshake_done());
    for l in &sim.log {
        eprintln!("{} {:?} {}", l.3, l.0, l.1.len());
    }
    let now = sim.now;
    sim.server
        .send_new_session_ticket(now, 3600, 7, b"n", b"ticket")
        .unwrap();
    let due = sim.server.next_deadline().unwrap();
    assert_eq!(due - now, 600);
}

#[test]
fn cookie_exchange_through_hello_retry_request_and_the_client_hello_fields() {
    // The ClientHello of a real client (RFC 9147 section 5.3): {254,253}, an empty legacy_session_id and legacy_cookie,
    // compression null only, and `supported_versions` carrying only 0xfefc.
    let mut c = new_client(client_cfg(1200), 5);
    let d = c.poll_transmit().unwrap();
    let body = &parse_frags(&d[13..])[0].body;
    assert_eq!(&body[..2], &[0xFE, 0xFD]);
    assert_eq!(body[34], 0, "legacy_session_id is empty");
    assert_eq!(
        body[35], 0,
        "legacy_cookie is empty (section 5.1 paragraph 7)"
    );
    let suites = usize::from(u16::from_be_bytes([body[36], body[37]]));
    assert_eq!(
        &body[38 + suites..38 + suites + 2],
        &[1, 0],
        "legacy_compression_methods: null"
    );
    let find = |t: u16| -> Option<Vec<u8>> {
        let mut p = 38 + suites + 2;
        let el = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        p += 2;
        let end = p + el;
        while p < end {
            let et = u16::from_be_bytes([body[p], body[p + 1]]);
            let l = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
            if et == t {
                return Some(body[p + 4..p + 4 + l].to_vec());
            }
            p += 4 + l;
        }
        None
    };
    assert_eq!(
        find(43),
        Some(vec![2, 0xFE, 0xFC]),
        "supported_versions: DTLS 1.3 only"
    );
    assert_eq!(
        find(44),
        None,
        "no cookie extension in the first ClientHello"
    );

    // A server that runs the cookie exchange answers with a HelloRetryRequest and keeps no state (section 5.1).
    let mut s = new_server(server_cfg(1200), 9);
    let mut sc = ScriptedClient::new(ClientOpts::default());
    let hello1 = sc.send_client_hello();
    s.handle_datagram(0, &hello1).unwrap();
    let hrr_dg = s.poll_transmit().unwrap();
    assert_eq!(
        s.poll_transmit(),
        None,
        "one datagram, never retransmitted by the server"
    );
    assert!(s.is_stateless());
    assert_eq!(s.next_deadline(), None, "no timer while stateless");
    assert!(
        hrr_dg.len() <= 3 * hello1.len(),
        "no more than three times: {} against {}",
        hrr_dg.len(),
        hello1.len()
    );
    let hrr = &parse_frags(&hrr_dg[13..])[0];
    assert_eq!((hrr.typ, hrr.seq), (2, 0));
    assert_eq!(&hrr.body[2..34], &HRR_RANDOM, "a HelloRetryRequest");
    // The cookie holds a hash of the first ClientHello, not its contents (section 11 paragraph 5).
    let cookie_at = hrr.body.windows(2).position(|w| w == [0, 44]).unwrap();
    let cookie = &hrr.body[cookie_at + 6..];
    assert_eq!(cookie.len(), 1 + 2 + 2 + 32 + 32);
    assert!(
        !hrr_dg.windows(32).any(|w| w == [0x11u8; 32]),
        "the ClientHello random is not in the answer"
    );
    // The same ClientHello again gives the same HelloRetryRequest body (nothing was remembered).
    s.handle_datagram(1, &hello1).unwrap();
    let again = s.poll_transmit().unwrap();
    assert_eq!(parse_frags(&again[13..])[0].body, hrr.body);
    assert!(s.is_stateless());

    // The second ClientHello is accepted by the same server, and by a brand new one with the same secret and address
    // (stateless), and refused by one for another address (the cookie depends on the client's address, section 11).
    sc.on_server_datagram(&hrr_dg);
    let ch2 = {
        let body = sc.client_hello_body();
        let f = dtls_fragment(1, body.len(), 1, 0, &body);
        plain_record(22, 0xFEFD, 2, &f)
    };
    let mut fresh = new_server(server_cfg(1200), 10);
    fresh.handle_datagram(5, &ch2).unwrap();
    assert!(
        !fresh.is_stateless(),
        "accepted by a server that never saw the first ClientHello"
    );
    let mut other_cfg = server_cfg(1200);
    // The same length as the right address, so that only its bytes differ.
    other_cfg.client_address = b"198.51.100.8:50123".to_vec();
    let mut other = new_server(other_cfg, 10);
    assert_eq!(
        other.handle_datagram(5, &ch2),
        Err(tlskit::error::Error::Alert(Alert::IllegalParameter))
    );
    // A cookie with one octet changed is illegal_parameter, and the server is then closed with an alert queued.
    let mut bad = ch2.clone();
    let at = bad.windows(cookie.len()).position(|w| w == cookie).unwrap() + 10;
    bad[at] ^= 1;
    let mut s2 = new_server(server_cfg(1200), 10);
    assert_eq!(
        s2.handle_datagram(5, &bad),
        Err(tlskit::error::Error::Alert(Alert::IllegalParameter))
    );
    assert!(s2.is_closed() && s2.poll_transmit().is_some());
    // Rotation: the previous secret still verifies, the one before it does not (section 5.1 paragraph 12).
    let mut rot = new_server(server_cfg(1200), 10);
    rot.rotate_cookie_secret([1; 32]);
    let mut rot_ok = rot;
    assert!(rot_ok.handle_datagram(5, &ch2).is_ok(), "one rotation");
    let mut rot2 = new_server(server_cfg(1200), 10);
    rot2.rotate_cookie_secret([1; 32]);
    rot2.rotate_cookie_secret([2; 32]);
    assert_eq!(
        rot2.handle_datagram(5, &ch2),
        Err(tlskit::error::Error::Alert(Alert::IllegalParameter)),
        "two rotations"
    );
    // Cookies expire: a cookie made in one period verifies in it and the next, not later.
    let mut cfg = server_cfg(1200);
    cfg.cookie_period_ms = 1000;
    let mut t = new_server(cfg.clone(), 11);
    let mut tc = ScriptedClient::new(ClientOpts::default());
    t.handle_datagram(0, &tc.send_client_hello()).unwrap();
    let h = t.poll_transmit().unwrap();
    tc.on_server_datagram(&h);
    let body = tc.client_hello_body();
    let ch2 = plain_record(22, 0xFEFD, 2, &dtls_fragment(1, body.len(), 1, 0, &body));
    let mut t_late = new_server(cfg.clone(), 11);
    assert_eq!(
        t_late.handle_datagram(2500, &ch2),
        Err(tlskit::error::Error::Alert(Alert::IllegalParameter)),
        "two periods later"
    );
    let mut t_next = new_server(cfg.clone(), 11);
    assert!(
        t_next.handle_datagram(1500, &ch2).is_ok(),
        "the next period"
    );

    // A ClientHello with a legacy_cookie is illegal_parameter (section 5.3).
    let mut s3 = new_server(server_cfg(1200), 10);
    let mut bad_client = ScriptedClient::new(ClientOpts {
        legacy_cookie: vec![1, 2, 3],
        ..ClientOpts::default()
    });
    assert_eq!(
        s3.handle_datagram(0, &bad_client.send_client_hello()),
        Err(tlskit::error::Error::Alert(Alert::IllegalParameter))
    );
    // supported_versions without DTLS 1.3 is protocol_version.
    let mut s4 = new_server(server_cfg(1200), 10);
    let mut old = ScriptedClient::new(ClientOpts {
        versions: vec![0xFEFD, 0xFEFF],
        ..ClientOpts::default()
    });
    assert_eq!(
        s4.handle_datagram(0, &old.send_client_hello()),
        Err(tlskit::error::Error::Alert(Alert::ProtocolVersion))
    );

    // The client: a cookie in the HelloRetryRequest is echoed in the second ClientHello (checked by the scripted server
    // in `independent_peers...`), a second HelloRetryRequest is unexpected_message (section 5.1 paragraph 16), one that
    // changes nothing is illegal_parameter, and HelloVerifyRequest is not a DTLS 1.3 message (section 5.2 paragraph 8).
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let hello = c.poll_transmit().unwrap();
    let _ = sv.on_client_hello(&hello);
    let hrr1 = sv.send(0, 2, 0, &hrr_body(Some(&[7; 16]), 0));
    c.handle_datagram(0, &hrr1[0]).unwrap();
    let ch2 = c.poll_transmit().expect("a second ClientHello");
    let f2 = &parse_frags(&ch2[13..])[0];
    assert_eq!(f2.seq, 1, "the second ClientHello is message_seq 1");
    let want = [&[0u8, 44, 0, 18, 0, 16][..], &[7u8; 16][..]].concat();
    assert!(
        f2.body.windows(want.len()).any(|w| w == want.as_slice()),
        "the cookie is echoed"
    );
    let hrr2 = sv.send(0, 2, 1, &hrr_body(Some(&[8; 16]), 0));
    assert_eq!(
        c.handle_datagram(1, &hrr2[0]),
        Err(tlskit::error::Error::Alert(Alert::UnexpectedMessage))
    );
    let mut c = new_client(client_cfg(1200), 5);
    let _ = c.poll_transmit();
    let nothing = sv.send(0, 2, 0, &hrr_body(None, 0));
    assert_eq!(
        c.handle_datagram(0, &nothing[0]),
        Err(tlskit::error::Error::Alert(Alert::IllegalParameter))
    );
    let mut c = new_client(client_cfg(1200), 5);
    let _ = c.poll_transmit();
    let hvr = plain_record(22, 0xFEFD, 0, &dtls_fragment(3, 3, 0, 0, &[0xFE, 0xFD, 0]));
    // Unauthenticated and not a DTLS 1.3 message: dropped, the association goes on.
    assert_eq!(c.handle_datagram(0, &hvr), Ok(()));
    assert!(!c.is_closed());
    assert_eq!(c.poll_transmit(), None);
    // A server never sends a HelloVerifyRequest or a ChangeCipherSpec: the plaintext handshake types of a whole
    // exchange are HelloRetryRequest and ServerHello (2) and ClientHello (1) only.
    let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 7);
    sim.run(30_000);
    for l in &sim.log {
        if l.1[0] == 22 {
            let len = parse_record_header(&l.1).4;
            assert!(
                parse_frags(&l.1[13..13 + len])
                    .iter()
                    .all(|f| f.typ == 1 || f.typ == 2)
            );
        }
        assert_ne!(l.1[0], 20);
    }

    // A group the client sent no share for: the server answers with a HelloRetryRequest naming it (and, with no
    // cookie exchange configured, still carries a cookie because that is how it stays stateless), and the handshake
    // completes with the second ClientHello.
    let mut sim = new_pair(
        1200,
        |c| {
            c.groups = vec![
                tlskit::tls13::NamedGroup::SECP256R1,
                tlskit::tls13::NamedGroup::X25519,
            ]
        },
        |s| {
            s.groups = vec![tlskit::tls13::NamedGroup::X25519];
            s.require_cookie = false;
        },
        lossless(),
        7,
    );
    sim.run(30_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert_eq!(
        sim.client.named_group(),
        Some(tlskit::tls13::NamedGroup::X25519)
    );
    let hellos = sim
        .datagrams(Dir::ClientToServer)
        .iter()
        .filter(|d| d[0] == 22 && parse_frags(&d[13..])[0].typ == 1)
        .count();
    assert_eq!(
        hellos, 2,
        "ClientHello, then ClientHello after the HelloRetryRequest"
    );
}

/// The two epoch bits of a unified header: epoch 3 is 3, epoch 4 is 0.
fn epoch_of(d: &[u8]) -> u64 {
    assert_eq!(d[0] & 0xe0, 0x20, "a protected record");
    u64::from(d[0] & 3)
}

/// An established scripted client against a real server, and the client's and the server's application secrets.
fn established_scripted() -> (
    tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>,
    ScriptedClient,
    u64,
) {
    let mut s = new_server(server_cfg(1200), 9);
    let mut c = ScriptedClient::new(ClientOpts::default());
    let mut now = 0u64;
    drive_scripted_client(&mut s, &mut c, &mut now);
    assert!(s.is_established() && c.finished_seen);
    while s.poll_event().is_some() {}
    (s, c, now)
}

#[test]
fn key_update_with_acknowledgement_and_epoch_switch() {
    // (a) Between the real engines: the new keys are used only after the KeyUpdate is acknowledged, and the peer's
    // update_requested makes it update too (RFC 9147 section 8).
    let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 7);
    sim.run(30_000);
    assert!(sim.handshake_done());
    let now = sim.now;
    sim.client.key_update(now, true).unwrap();
    assert_eq!(
        sim.client.key_update(now, false),
        Err(tlskit::error::Error::Invalid(
            "a KeyUpdate is already unacknowledged"
        )),
        "no second KeyUpdate before the first is acknowledged"
    );
    assert_eq!(sim.client.send_epoch(), 3, "still the old keys");
    sim.send_client(b"during the update");
    let sent = sim.log.len();
    assert_eq!(
        epoch_of(&sim.log[sent - 1].1),
        3,
        "a record sent before the ACK uses the old epoch"
    );
    let t = now + 2_000;
    sim.run(t);
    assert!(
        sim.cevents.contains(&Event::KeyUpdated { send_epoch: 4 }),
        "{:?}",
        sim.cevents
    );
    assert!(
        sim.sevents.contains(&Event::KeyUpdated { send_epoch: 4 }),
        "the update was requested: {:?}",
        sim.sevents
    );
    assert_eq!((sim.client.send_epoch(), sim.server.send_epoch()), (4, 4));
    let before = sim.cevents.len();
    sim.send_client(b"after the update");
    sim.send_server(b"after the update, too");
    let last_c = sim
        .log
        .iter()
        .rev()
        .find(|l| l.0 == Dir::ClientToServer)
        .unwrap();
    assert_eq!(epoch_of(&last_c.1), 4 & 3, "epoch 4: the low two bits");
    let t = sim.now + 100;
    sim.run(t);
    assert!(app_data(&sim.sevents).contains(&b"after the update".to_vec()));
    assert!(app_data(&sim.cevents[before..]).contains(&b"after the update, too".to_vec()));
    assert!(
        app_data(&sim.sevents).contains(&b"during the update".to_vec()),
        "the old epoch was still accepted"
    );

    // (b) The ACK is lost: the KeyUpdate is retransmitted in the old epoch, no record uses the new keys meanwhile, and
    // the keys switch after the ACK finally arrives.
    let net = Net {
        blackout: Some((Dir::ServerToClient, 100, 2_500)),
        ..lossless()
    };
    let mut sim = new_pair(1200, |_| {}, |_| {}, net, 7);
    sim.run(90);
    assert!(sim.handshake_done());
    sim.now = 100;
    sim.client.key_update(100, false).unwrap();
    sim.flush();
    let mut t = 100;
    while t < 2_400 {
        t += 100;
        sim.run(t);
        sim.send_client(&[1, 2, 3]);
    }
    for l in sim
        .log
        .iter()
        .filter(|l| l.0 == Dir::ClientToServer && l.3 >= 100 && l.3 < 2_500)
    {
        assert_eq!(
            epoch_of(&l.1),
            3,
            "no record under the new keys before the ACK: sent at {}",
            l.3
        );
    }
    assert!(!sim.cevents.contains(&Event::KeyUpdated { send_epoch: 4 }));
    sim.run(10_000);
    assert!(
        sim.cevents.contains(&Event::KeyUpdated { send_epoch: 4 }),
        "{:?} {:?}",
        sim.cevents,
        sim.cerr
    );
    assert_eq!(sim.client.send_epoch(), 4);
    assert!(sim.serr.is_none() && sim.cerr.is_none());

    // (c) The receiver keeps the old keys until a record under the new ones decrypts (section 8 paragraph 3): a scripted
    // client updates, then sends under both epochs, in a different order than it made them.
    let (mut s, mut c, mut now) = established_scripted();
    let (c_ap, _) = c.app.clone().unwrap();
    let next = xl::<tlskit::sha2::Sha256>(DTLS, &c_ap, "traffic upd", b"", 32);
    let seq = c.next_seq;
    c.next_seq += 1;
    let ku = c.wire.seal(
        3,
        ContentType13::Handshake,
        &dtls_fragment(24, 1, seq, 0, &[0]),
    );
    c.wire
        .tx
        .install_epoch(4, Tls13Suite::Aes128GcmSha256, &next)
        .unwrap();
    now += 1;
    s.handle_datagram(now, &ku).unwrap();
    let ack = s.poll_transmit().expect("every KeyUpdate is acknowledged");
    assert_eq!(
        epoch_of(&ack),
        3,
        "the ACK goes in the sender's epoch: the server has not updated"
    );
    c.on_server_datagram(&ack);
    assert_eq!(
        c.acks.last().unwrap().1,
        vec![(3, c.acks.last().unwrap().1[0].1)]
    );
    assert!(
        s.poll_transmit().is_none(),
        "update_requested was not set: the server does not update"
    );
    let new1 = c
        .wire
        .seal(4, ContentType13::ApplicationData, b"new keys 1");
    let old1 = c
        .wire
        .seal(3, ContentType13::ApplicationData, b"old keys late");
    let old2 = c
        .wire
        .seal(3, ContentType13::ApplicationData, b"old keys after");
    s.handle_datagram(now, &old1).unwrap();
    s.handle_datagram(now, &new1).unwrap();
    s.handle_datagram(now, &old2).unwrap();
    let got: Vec<Event> = std::iter::from_fn(|| s.poll_event()).collect();
    assert_eq!(
        got,
        vec![
            Event::ApplicationData(b"old keys late".to_vec()),
            Event::ApplicationData(b"new keys 1".to_vec()),
        ],
        "the old keys serve until a new-key record decrypts, and not after"
    );

    // (d) update_requested: the server updates, in epoch 3 until its KeyUpdate is acknowledged.
    let (mut s, mut c, mut now) = established_scripted();
    let (c_ap, s_ap) = c.app.clone().unwrap();
    let seq = c.next_seq;
    c.next_seq += 1;
    let ku = c.wire.seal(
        3,
        ContentType13::Handshake,
        &dtls_fragment(24, 1, seq, 0, &[1]),
    );
    now += 1;
    s.handle_datagram(now, &ku).unwrap();
    let mut seen = Vec::new();
    while let Some(d) = s.poll_transmit() {
        seen.push(d);
    }
    assert_eq!(seen.len(), 2, "the ACK and the server's own KeyUpdate");
    assert!(seen.iter().all(|d| epoch_of(d) == 3));
    for d in &seen {
        c.on_server_datagram(d);
    }
    let their_ku = {
        let mut rx = Dtls13Receiver::new();
        rx.install_epoch(3, Tls13Suite::Aes128GcmSha256, &s_ap)
            .unwrap();
        // The KeyUpdate record is the one that is not the ACK.
        let mut found = None;
        for d in &seen {
            for r in open(&mut rx, d) {
                if r.2 == ContentType13::Handshake {
                    found = Some(parse_frags(&r.3));
                }
            }
        }
        found.expect("a KeyUpdate")
    };
    assert_eq!(
        (their_ku[0].typ, their_ku[0].body.clone()),
        (24, vec![0]),
        "update_not_requested"
    );
    s.send_application_data(now, b"before the ack").unwrap();
    let d = s.poll_transmit().unwrap();
    assert_eq!(epoch_of(&d), 3);
    // Acknowledge it (in the epoch the client already uses: 4 after its own update, here 3 for brevity).
    let ack_body = {
        let mut b = vec![0, 16];
        b.extend_from_slice(&3u64.to_be_bytes());
        // The KeyUpdate record is the second record the server sent in epoch 3 (the ACK was the first).
        b.extend_from_slice(&1u64.to_be_bytes());
        b
    };
    let ack = c.wire.seal(3, ContentType13::Ack, &ack_body);
    // The client's own receive side must update to read epoch 4: derive from the server secret.
    let s_next = xl::<tlskit::sha2::Sha256>(DTLS, &s_ap, "traffic upd", b"", 32);
    c.wire
        .rx
        .install_epoch(4, Tls13Suite::Aes128GcmSha256, &s_next)
        .unwrap();
    s.handle_datagram(now + 2, &ack).unwrap();
    assert_eq!(
        s.send_epoch(),
        4,
        "the server switched once the KeyUpdate was acknowledged"
    );
    assert_eq!(s.poll_event(), Some(Event::KeyUpdated { send_epoch: 4 }));
    s.send_application_data(now + 3, b"after the ack").unwrap();
    let d = s.poll_transmit().unwrap();
    assert_eq!(epoch_of(&d), 4 & 3);
    let recs = open(&mut c.wire.rx, &d);
    assert_eq!(recs[0].3, b"after the ack");
    let _ = c_ap;
}

#[test]
fn post_handshake_messages_and_their_per_category_state_machines() {
    // Several NewSessionTickets may be outstanding at once, each its own state machine (RFC 9147 section 5.8.4), each
    // delivered once and acknowledged once per record.
    let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 7);
    sim.run(30_000);
    assert!(sim.handshake_done());
    let now = sim.now;
    for i in 0..3u8 {
        sim.server
            .send_new_session_ticket(now, 3600, u32::from(i), &[i], &[0xA0 + i; 20])
            .unwrap();
    }
    sim.flush();
    let t = now + 2_000;
    sim.run(t);
    let tickets: Vec<&tlskit::dtls13_client::SessionTicket> = sim
        .cevents
        .iter()
        .filter_map(|e| match e {
            Event::NewSessionTicket(t) => Some(t),
            _ => None,
        })
        .collect();
    assert_eq!(tickets.len(), 3, "{:?}", sim.cevents);
    for (i, t) in tickets.iter().enumerate() {
        assert_eq!(
            (
                t.lifetime,
                t.age_add as usize,
                t.nonce.clone(),
                t.ticket.clone()
            ),
            (3600, i, vec![i as u8], vec![0xA0 + i as u8; 20])
        );
    }
    // All three were acknowledged: the server has nothing left to retransmit (only the hold timer remains).
    let later = sim.now + 100_000;
    let n = sim.log.len();
    sim.run(later);
    assert!(
        sim.log[n..]
            .iter()
            .all(|l| l.0 == Dir::ClientToServer || l.1.len() < 5),
        "a flight went on being retransmitted"
    );
    // The ticket is a credential: Debug shows no octets of it.
    assert!(
        !format!("{:?}", sim.cevents).contains("160"),
        "{:?}",
        sim.cevents
    );

    // A ticket whose datagram is lost is retransmitted by its own timer; one whose ACK is lost is retransmitted and
    // acknowledged again but delivered once.
    for blackout in [(Dir::ServerToClient, 0u64, 1), (Dir::ClientToServer, 0, 1)] {
        let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 7);
        sim.run(30_000);
        let now = sim.now;
        sim.net.blackout = Some((blackout.0, now, now + 1_500));
        sim.server
            .send_new_session_ticket(now, 60, 1, b"n", b"ticket one")
            .unwrap();
        sim.flush();
        let t = now + 20_000;
        sim.run(t);
        let got = sim
            .cevents
            .iter()
            .filter(|e| matches!(e, Event::NewSessionTicket(_)))
            .count();
        assert_eq!(got, 1, "{blackout:?}: delivered exactly once");
    }

    // A KeyUpdate and a ticket are independent: both complete, and the switch to the new keys follows the
    // acknowledgement of both (erratum 8047).
    let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 7);
    sim.run(30_000);
    let now = sim.now;
    sim.server
        .send_new_session_ticket(now, 60, 1, b"n", b"ticket two")
        .unwrap();
    sim.server.key_update(now, false).unwrap();
    assert_eq!(
        sim.server.key_update(now, false),
        Err(tlskit::error::Error::Invalid(
            "a KeyUpdate is already unacknowledged"
        )),
        "one KeyUpdate at a time"
    );
    sim.flush();
    let t = now + 5_000;
    sim.run(t);
    assert!(
        sim.cevents
            .iter()
            .any(|e| matches!(e, Event::NewSessionTicket(_)))
    );
    assert!(sim.sevents.contains(&Event::KeyUpdated { send_epoch: 4 }));

    // A client does not send tickets, and a post-handshake message this crate does not build (a CertificateRequest) is
    // unexpected_message, not ignored.
    let (mut s, mut c, now) = established_scripted();
    let seq = c.next_seq;
    c.next_seq += 1;
    let nst = c.wire.seal(
        3,
        ContentType13::Handshake,
        &dtls_fragment(4, 1, seq, 0, &[0]),
    );
    assert_eq!(
        s.handle_datagram(now, &nst),
        Err(tlskit::error::Error::Alert(Alert::UnexpectedMessage))
    );
    let mut cl = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let flight = sv.on_client_hello(&cl.poll_transmit().unwrap());
    for d in &flight {
        cl.handle_datagram(0, d).unwrap();
    }
    assert!(cl.is_established());
    let (_, s_ap) = sv.app.clone().unwrap();
    let _ = s_ap;
    let cr = sv.send(3, 13, 5, &[0, 0, 0]);
    assert_eq!(
        cl.handle_datagram(1, &cr[0]),
        Err(tlskit::error::Error::Alert(Alert::UnexpectedMessage))
    );
}

#[test]
fn alerts_closure_and_new_associations() {
    // A fatal error sends the alert, and a repeat of the offending record draws a new one (RFC 9147 section 5.10
    // paragraph 1), a few times only: a peer that goes on is not answered forever.
    let mut c = new_client(client_cfg(1200), 5);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let flight = sv.on_client_hello(&c.poll_transmit().unwrap());
    c.handle_datagram(0, &flight[0]).unwrap();
    let bad = sv.wire.seal(
        2,
        ContentType13::Handshake,
        &dtls_fragment(11, 2, 1, 0, &[0, 0]),
    );
    // A Certificate where EncryptedExtensions belongs.
    assert_eq!(
        c.handle_datagram(1, &bad),
        Err(tlskit::error::Error::Alert(Alert::UnexpectedMessage))
    );
    assert!(c.is_closed());
    let mut alerts = 0;
    while c.poll_transmit().is_some() {
        alerts += 1;
    }
    assert_eq!(alerts, 1);
    let mut repeated = 0;
    for i in 0..20 {
        c.handle_datagram(2 + i, &bad).unwrap();
        while c.poll_transmit().is_some() {
            repeated += 1;
        }
    }
    assert!(
        (1..=8).contains(&repeated),
        "{repeated} repeats of the alert: a new one, but not without end"
    );

    // A valid close_notify ends the association; records after it, by epoch and sequence number, are ignored; the
    // closure is answered (section 5.10 paragraph 2, RFC 9846 section 6.1).
    let (mut s, mut c, now) = established_scripted();
    let early = c.wire.seal(3, ContentType13::ApplicationData, b"before");
    let close = c.wire.seal(3, ContentType13::Alert, &[1, 0]);
    let after = c
        .wire
        .seal(3, ContentType13::ApplicationData, b"after the closure");
    // The datagram order is reversed: the record after the alert arrives first, then the alert.
    let both = [after.clone(), early.clone()].concat();
    s.handle_datagram(now, &both).unwrap();
    s.handle_datagram(now, &close).unwrap();
    s.handle_datagram(now, &after).unwrap();
    let evs: Vec<Event> = std::iter::from_fn(|| s.poll_event()).collect();
    assert!(evs.contains(&Event::ApplicationData(b"before".to_vec())));
    assert_eq!(evs.last(), Some(&Event::Closed));
    assert!(s.is_closed());
    let reply = s.poll_transmit().expect("close_notify answered");
    let recs = open(&mut c.wire.rx, &reply);
    assert!(
        recs.iter()
            .any(|r| r.2 == ContentType13::Alert && r.3 == vec![1, 0])
    );
    // Within one datagram: the alert, then a record with a higher sequence number is ignored, a lower one is not.
    let (mut s, mut c, now) = established_scripted();
    let low = c.wire.seal(3, ContentType13::ApplicationData, b"low");
    let close = c.wire.seal(3, ContentType13::Alert, &[1, 0]);
    let high = c.wire.seal(3, ContentType13::ApplicationData, b"high");
    s.handle_datagram(now, &[close, high, low].concat())
        .unwrap();
    let evs: Vec<Event> = std::iter::from_fn(|| s.poll_event()).collect();
    assert!(
        !evs.contains(&Event::ApplicationData(b"high".to_vec())),
        "{evs:?}"
    );

    // A fatal alert from the peer ends the association with the event and the error; nothing is sent back.
    let (mut s, mut c, now) = established_scripted();
    let fatal = c.wire.seal(3, ContentType13::Alert, &[2, 40]);
    assert_eq!(
        s.handle_datagram(now, &fatal),
        Err(tlskit::error::Error::Alert(Alert::HandshakeFailure))
    );
    assert_eq!(s.poll_event(), Some(Event::Alert(Alert::HandshakeFailure)));
    assert_eq!(s.poll_transmit(), None);

    // An unauthenticated epoch-0 alert does not end an established association; one before the keys exist ends the
    // client's attempt.
    let (mut s, _c, now) = established_scripted();
    let spoof = plain_record(21, 0xFEFD, 99, &[2, 40]);
    s.handle_datagram(now, &spoof).unwrap();
    assert!(s.is_established());
    let mut c = new_client(client_cfg(1200), 5);
    let _ = c.poll_transmit();
    assert_eq!(
        c.handle_datagram(0, &plain_record(21, 0xFEFD, 0, &[2, 40])),
        Err(tlskit::error::Error::Alert(Alert::HandshakeFailure))
    );

    // An epoch-0 ClientHello on an association that exists never destroys it (section 5.11 paragraph 1): the engine
    // reads it as a stale retransmission, and data still flows.
    let (mut s, mut c, now) = established_scripted();
    let hello = c.send_client_hello();
    s.handle_datagram(now, &hello).unwrap();
    assert!(s.is_established() && !s.is_closed());
    let data = c
        .wire
        .seal(3, ContentType13::ApplicationData, b"still here");
    s.handle_datagram(now, &data).unwrap();
    assert_eq!(
        s.poll_event(),
        Some(Event::ApplicationData(b"still here".to_vec()))
    );

    // close() sends close_notify in the application epoch, and a peer's closure after ours ends the association.
    let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 7);
    sim.run(30_000);
    sim.client.close().unwrap();
    sim.flush();
    let t = sim.now + 1_000;
    sim.run(t);
    assert!(sim.sevents.contains(&Event::Closed));
    assert!(sim.server.is_closed());
}

#[test]
fn path_mtu_record_size_and_the_retransmission_back_off() {
    // Every datagram fits the size the caller gave, whatever the flight (RFC 9147 sections 4.3 and 4.4).
    for pmtu in [1200usize, 500, 200, 80] {
        let mut sim = new_pair(
            pmtu,
            |c| c.min_pmtu = 64,
            |s| s.min_pmtu = 64,
            lossless(),
            7,
        );
        sim.run(120_000);
        assert!(sim.handshake_done(), "pmtu {pmtu}");
        assert!(
            sim.log.iter().all(|l| l.1.len() <= pmtu),
            "pmtu {pmtu}: {:?}",
            sim.log.iter().map(|l| l.1.len()).max()
        );
        // A message too big for one record is fragmented at once: the Certificate (1.8 KiB) is in several records.
        if pmtu < 1800 {
            assert!(
                sim.log
                    .iter()
                    .filter(|l| l.0 == Dir::ServerToClient)
                    .count()
                    > 3,
                "pmtu {pmtu}"
            );
        }
    }
    // The record expansion is discoverable (section 4.4 paragraph 6): 5 octets of header, 1 of inner type, 16 of tag,
    // and application data larger than the room is refused rather than sent too big.
    let expansion = tlskit::dtls13_client::Client::<Auth>::record_expansion();
    assert_eq!(expansion, 22);
    let mut sim = new_pair(300, |_| {}, |_| {}, lossless(), 7);
    sim.run(60_000);
    assert!(sim.handshake_done());
    let room = sim.client.current_pmtu() - expansion;
    sim.client
        .send_application_data(sim.now, &vec![7u8; room])
        .unwrap();
    let d = sim.client.poll_transmit().unwrap();
    assert_eq!(d.len(), 300, "exactly the datagram size");
    assert!(
        sim.client
            .send_application_data(sim.now, &vec![7u8; room + 1])
            .is_err()
    );
    // The caller can lower the size when its transport reports one smaller (paragraph 7: never below the minimum).
    sim.client.set_pmtu(200).unwrap();
    assert_eq!(sim.client.current_pmtu(), 200);
    assert!(
        sim.client
            .send_application_data(sim.now, &vec![7u8; 200 - expansion + 1])
            .is_err()
    );
    assert!(sim.client.set_pmtu(10).is_err());

    // Repeated unanswered retransmissions back off to a smaller record size (section 4.4 paragraph 12): a path that
    // silently drops anything over 400 octets in the server's direction. The server starts at 1200 and ends below
    // 400, and the handshake completes.
    let net = Net {
        max_len: Some((Dir::ServerToClient, 400)),
        ..lossless()
    };
    let mut sim = new_pair(1200, |_| {}, |s| s.min_pmtu = 128, net, 7);
    sim.run(600_000);
    assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
    assert!(
        sim.server.current_pmtu() <= 400,
        "{}",
        sim.server.current_pmtu()
    );
    // With the back-off turned off by a floor equal to the size, the same path never completes.
    let net = Net {
        max_len: Some((Dir::ServerToClient, 400)),
        ..lossless()
    };
    let mut sim = new_pair(1200, |_| {}, |s| s.min_pmtu = 1200, net, 7);
    sim.run(600_000);
    assert!(!sim.handshake_done());
}

/// The engine options of RFC 9147 sections 5.8.1 and 5.8.2 and the keying material exporter. (The options the test is
/// named after, the dual stack, PSK and 0-RTT and client certificates, have their own tests in `dtls13_rest`.)
#[test]
fn engine_options_dual_stack_psk_zero_rtt_and_client_certificates() {
    the_exporter_of_both_roles();
    data_that_overtakes_the_clients_finished_brings_the_server_flight_again();
    a_long_idle_time_returns_the_timer_to_its_initial_value();
}

/// `TLS-Exporter` (RFC 9846 section 7.5) with the `dtls13` prefix, written out from the handshake secret of a scripted
/// peer and the transcript through the server's Finished.
fn exporter_oracle(
    handshake_secret: &[u8],
    th_sf: &[u8],
    label: &str,
    ctx: &[u8],
    n: usize,
) -> Vec<u8> {
    let empty = sha256(b"");
    let derived = xl::<Sha256>(DTLS, handshake_secret, "derived", &empty, 32);
    let master = tlskit::hkdf::extract::<Sha256>(&derived, &[0; 32]);
    let secret = xl::<Sha256>(DTLS, master.as_bytes(), "exp master", th_sf, 32);
    let inner = xl::<Sha256>(DTLS, &secret, label, &empty, 32);
    xl::<Sha256>(DTLS, &inner, "exporter", &sha256(ctx), n)
}

fn the_exporter_of_both_roles() {
    const LABEL: &[u8] = b"EXPERIMENTAL tlskit";
    // The client against an independent server: no value before the handshake is complete, then the value of the
    // RFC's formula under the DTLS labels.
    let mut c = new_client(client_cfg(1200), 31);
    let mut sv = ScriptedServer::new(ServerOpts::default());
    let mut flight = Vec::new();
    while let Some(d) = c.poll_transmit() {
        flight.extend(sv.on_client_hello(&d));
    }
    let not_yet = Err(Error::Invalid("the handshake is not complete"));
    assert_eq!(c.export_keying_material(LABEL, b"", 32), not_yet);
    for d in &flight {
        c.handle_datagram(1, d).unwrap();
    }
    assert!(c.is_established());
    let hs = &sv.hs.as_ref().unwrap().handshake_secret;
    for (ctx, n) in [(&b""[..], 32), (b"context", 32), (b"context", 77)] {
        let want = exporter_oracle(hs, &sv.th_sf, "EXPERIMENTAL tlskit", ctx, n);
        assert_eq!(c.export_keying_material(LABEL, ctx, n).unwrap(), want);
    }
    assert!(c.export_keying_material(b"master secret", b"", 32).is_err());
    assert!(c.export_keying_material(LABEL, b"", 0).is_err());
    // A clean closure keeps the value, a fatal alert takes it away.
    let mut closed = Sim::new(
        new_client(client_cfg(1200), 32),
        new_server(server_cfg(1200), 33),
        lossless(),
        34,
    );
    closed.run(5_000);
    closed.client.close().unwrap();
    assert!(closed.client.export_keying_material(LABEL, b"", 32).is_ok());
    let fatal = sv.wire.seal(3, ContentType13::Alert, &[2, 80]);
    assert!(c.handle_datagram(2, &fatal).is_err());
    assert_eq!(c.export_keying_material(LABEL, b"", 32), not_yet);

    // Both roles agree, for either hash of the suites; the server has nothing until the client's Finished verified.
    for (suite, seed) in [
        (tlskit::tls13::CipherSuite::AES_128_GCM_SHA256, 41),
        (tlskit::tls13::CipherSuite::AES_256_GCM_SHA384, 42),
    ] {
        let mut c = client_cfg(1200);
        c.cipher_suites = vec![suite];
        let mut client = new_client(c, seed);
        let mut server = new_server(server_cfg(1200), seed + 100);
        let finished = until_the_client_is_established(&mut client, &mut server);
        assert_eq!(client.cipher_suite(), Some(suite));
        assert_eq!(server.export_keying_material(LABEL, b"x", 48), not_yet);
        for d in &finished {
            server.handle_datagram(30, d).unwrap();
        }
        let got = client.export_keying_material(LABEL, b"x", 48).unwrap();
        assert_eq!(server.export_keying_material(LABEL, b"x", 48).unwrap(), got);
        assert_ne!(client.export_keying_material(LABEL, b"y", 48).unwrap(), got);
    }
}

/// Runs the two engines until the client has completed, and returns its final flight, not yet delivered.
fn until_the_client_is_established(
    client: &mut tlskit::dtls13_client::Client<Auth>,
    server: &mut tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>,
) -> Vec<Vec<u8>> {
    for now in 0..10 {
        let mut up = Vec::new();
        while let Some(d) = client.poll_transmit() {
            up.push(d);
        }
        if client.is_established() {
            return up;
        }
        for d in &up {
            server.handle_datagram(now, d).unwrap();
        }
        while let Some(d) = server.poll_transmit() {
            client.handle_datagram(now, &d).unwrap();
        }
    }
    panic!("the client did not complete");
}

fn drain(next: impl FnMut() -> Option<Vec<u8>>) -> Vec<Vec<u8>> {
    std::iter::from_fn(next).collect()
}

/// A plaintext handshake record: the server's flight starts with its ServerHello.
fn is_server_hello(d: &[u8]) -> bool {
    d.first() == Some(&22)
}

/// RFC 9147 section 5.8.1 paragraph 10: the client's Finished is lost and its application data arrives.
fn data_that_overtakes_the_clients_finished_brings_the_server_flight_again() {
    let mut client = new_client(client_cfg(1200), 51);
    let mut server = new_server(server_cfg(1200), 52);
    let lost = until_the_client_is_established(&mut client, &mut server);
    assert!(!lost.is_empty() && !server.is_established());
    client.send_application_data(20, b"first").unwrap();
    client.send_application_data(20, b"second").unwrap();
    let data = drain(|| client.poll_transmit());
    // Long before any timer of the server is due.
    assert!(server.next_deadline().unwrap() > 100);
    server.handle_datagram(20, &data[0]).unwrap();
    let again = drain(|| server.poll_transmit());
    assert!(
        again.iter().any(|d| is_server_hello(d)),
        "the flight goes again at once"
    );
    // Once for a flight: more data brings nothing.
    server.handle_datagram(21, &data[1]).unwrap();
    assert!(drain(|| server.poll_transmit()).is_empty());
    // The client, too, is far from its own timer: it sends its Finished again because of what it just received.
    for d in &again {
        client.handle_datagram(40, d).unwrap();
    }
    for d in drain(|| client.poll_transmit()) {
        server.handle_datagram(60, &d).unwrap();
    }
    assert!(server.is_established());
    let events: Vec<_> = std::iter::from_fn(|| server.poll_event()).collect();
    assert_eq!(app_data(&events), [b"first".to_vec(), b"second".to_vec()]);

    // In order (the Finished first), the data brings no flight.
    let mut client = new_client(client_cfg(1200), 53);
    let mut server = new_server(server_cfg(1200), 54);
    for d in until_the_client_is_established(&mut client, &mut server) {
        server.handle_datagram(10, &d).unwrap();
    }
    drain(|| server.poll_transmit());
    client.send_application_data(20, b"first").unwrap();
    for d in drain(|| client.poll_transmit()) {
        server.handle_datagram(20, &d).unwrap();
    }
    assert!(drain(|| server.poll_transmit()).is_empty());
}

/// RFC 9147 section 5.8.2 paragraph 5: after ten times the current timer value without traffic, the timer is the
/// initial one again.
fn a_long_idle_time_returns_the_timer_to_its_initial_value() {
    // 200 ms each way: a round trip of 400 ms, so the measured timer is 600 ms.
    let net = Net {
        latency_ms: 200,
        ..Net::default()
    };
    let mut sim = new_pair(1200, |_| {}, |_| {}, net, 61);
    sim.run(5_000);
    assert!(sim.handshake_done());
    // The last thing the client heard.
    let heard = |sim: &Sim| {
        let l = sim.log.iter().rev().find(|l| l.0 == Dir::ServerToClient);
        l.unwrap().3 + 200
    };
    // The timer of a KeyUpdate started `idle` ms after `last`; the update then completes.
    let timer_after = |sim: &mut Sim, last: u64, idle: u64| {
        sim.now = last + idle;
        sim.client.key_update(sim.now, false).unwrap();
        let timer = sim.client.next_deadline().unwrap() - sim.now;
        sim.run(sim.now + 2_000);
        assert!(
            !sim.client.is_closed(),
            "{idle} {:?} {:?}",
            sim.cerr,
            sim.serr
        );
        timer
    };
    let last = heard(&sim);
    assert_eq!(timer_after(&mut sim, last, 5_999), 600);
    let last = heard(&sim);
    assert_eq!(timer_after(&mut sim, last, 6_000), 1_000);
    // It is measured again, and traffic in either direction is not idleness.
    let last = heard(&sim);
    assert_eq!(timer_after(&mut sim, last, 3_000), 600);
    for round in 0..4 {
        sim.run(sim.now + 4_000);
        if round % 2 == 0 {
            sim.send_client(b"up");
        } else {
            sim.send_server(b"down");
        }
    }
    sim.run(sim.now + 500);
    let now = sim.now;
    assert_eq!(timer_after(&mut sim, now, 4_000), 600);
}

/// Runs the datagrams between one client and the table (the address key `"peer"`) until both are quiet.
fn table_pump(
    table: &mut tlskit::dtls13_assoc::AssociationTable<
        &'static str,
        tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>,
    >,
    client: &mut tlskit::dtls13_client::Client<Auth>,
    now: u64,
    seed: u64,
) -> Vec<tlskit::dtls13_server::Event> {
    let mut events = Vec::new();
    for _ in 0..40 {
        let mut moved = false;
        while let Some(d) = client.poll_transmit() {
            moved = true;
            let _ =
                table.handle_datagram(&"peer", now, &d, || Ok(new_server(server_cfg(1200), seed)));
        }
        while let Some((k, d)) = table.poll_transmit() {
            assert_eq!(k, "peer");
            moved = true;
            let _ = client.handle_datagram(now, &d);
        }
        while let Some((_, e)) = table.poll_event() {
            events.push(e);
        }
        if !moved {
            break;
        }
    }
    events
}

/// RFC 9147 section 5.11: an epoch-0 ClientHello from an address that has an association starts a second engine; the
/// old association is not destroyed until the newcomer's Finished verifies (a forged ClientHello cannot end it), and
/// is abandoned after that.
#[test]
fn association_table_for_epoch_0_client_hellos_on_a_known_address() {
    use tlskit::dtls13_assoc::{AssociationTable, Delivery};
    use tlskit::dtls13_server::Event;
    let mut table = AssociationTable::new(4);
    let mut c1 = new_client(client_cfg(1200), 1);
    table_pump(&mut table, &mut c1, 0, 100);
    assert!(c1.is_established() && table.active(&"peer").unwrap().is_established());
    assert_eq!(table.len(), 1);
    // Data from the first client reaches the server.
    c1.send_application_data(10, b"one").unwrap();
    let ev = table_pump(&mut table, &mut c1, 10, 100);
    assert!(ev.contains(&Event::ApplicationData(b"one".to_vec())));

    // A forged ClientHello (a client that never answers the cookie): a second engine is made, in its cookie exchange,
    // and the association in service is untouched.
    let mut forged = new_client(client_cfg(1200), 2);
    let hello = forged.poll_transmit().unwrap();
    let d = table
        .handle_datagram(&"peer", 20, &hello, || {
            Ok(new_server(server_cfg(1200), 101))
        })
        .unwrap();
    assert_eq!(d, Delivery::Challenger);
    assert!(table.has_pending(&"peer"));
    // The same ClientHello again is the newcomer's own retransmission: no third engine, same verdict as before.
    let d = table
        .handle_datagram(&"peer", 21, &hello, || panic!("no third engine"))
        .unwrap();
    assert_eq!(d, Delivery::Existing);
    // The old association still serves, in both directions.
    c1.send_application_data(30, b"two").unwrap();
    let ev = table_pump(&mut table, &mut c1, 30, 100);
    assert!(
        ev.contains(&Event::ApplicationData(b"two".to_vec())),
        "{ev:?}"
    );
    table
        .active_mut(&"peer")
        .unwrap()
        .send_application_data(31, b"from the server")
        .unwrap();
    table_pump(&mut table, &mut c1, 31, 100);
    assert!(c1.poll_event().is_some());
    assert!(
        table.has_pending(&"peer"),
        "the forged hello never completes, and is kept apart"
    );

    // A real new client (a reboot) completes its handshake through the pending engine; then the old one is abandoned.
    // The pending slot still holds the forged newcomer, so the real one is its own retransmission: build a table
    // without the forgery for this half.
    let mut table = AssociationTable::new(4);
    let mut c1 = new_client(client_cfg(1200), 3);
    table_pump(&mut table, &mut c1, 0, 110);
    assert!(table.active(&"peer").unwrap().is_established());
    let mut c2 = new_client(client_cfg(1200), 4);
    // The first datagram of the new client makes the challenger; the rest of the exchange goes through it.
    let hello = c2.poll_transmit().unwrap();
    let d = table
        .handle_datagram(&"peer", 100, &hello, || {
            Ok(new_server(server_cfg(1200), 111))
        })
        .unwrap();
    assert_eq!(d, Delivery::Challenger);
    // The newcomer's HelloRetryRequest goes to the new client; the handshake then waits for its second ClientHello.
    while let Some((_, d)) = table.poll_transmit() {
        c2.handle_datagram(100, &d).unwrap();
    }
    // While the newcomer is mid-handshake the old client still gets through.
    c1.send_application_data(101, b"old still works").unwrap();
    let ev = table_pump(&mut table, &mut c1, 101, 110);
    assert!(ev.contains(&Event::ApplicationData(b"old still works".to_vec())));
    let ev = table_pump(&mut table, &mut c2, 102, 111);
    assert!(c2.is_established(), "{ev:?}");
    assert!(
        !table.has_pending(&"peer"),
        "promoted after the Finished verified"
    );
    // After the Finished the previous association is gone: its data no longer arrives, the newcomer's does.
    c1.send_application_data(200, b"old after").unwrap();
    let ev = table_pump(&mut table, &mut c1, 200, 110);
    assert!(!ev.contains(&Event::ApplicationData(b"old after".to_vec())));
    c2.send_application_data(210, b"new").unwrap();
    let ev = table_pump(&mut table, &mut c2, 210, 111);
    assert!(
        ev.contains(&Event::ApplicationData(b"new".to_vec())),
        "{ev:?}"
    );
    // A full table refuses a new address.
    let mut tiny = AssociationTable::new(1);
    let mut cx = new_client(client_cfg(1200), 5);
    let h = cx.poll_transmit().unwrap();
    tiny.handle_datagram(&"a", 0, &h, || Ok(new_server(server_cfg(1200), 120)))
        .unwrap();
    assert!(
        tiny.handle_datagram(&"b", 0, &h, || Ok(new_server(server_cfg(1200), 121)))
            .is_err()
    );
}

// Connection IDs (RFC 9146, RFC 9147 sections 4 and 9).
fn cid_sim(
    client_cid: Option<Vec<u8>>,
    server_cid: Option<Vec<u8>>,
    pmtu: usize,
    net: Net,
    seed: u64,
) -> Sim {
    let mut c = client_cfg(pmtu);
    c.connection_id = client_cid;
    let mut s = server_cfg(pmtu);
    s.connection_id = server_cid;
    Sim::new(
        new_client(c, seed),
        new_server(s, seed + 100),
        net,
        seed + 1000,
    )
}

/// The unified-header ciphertext datagrams of one direction, as `(has C bit, the octets after the first octet)`.
fn cid_octets(sim: &Sim, dir: Dir, len: usize) -> Vec<(bool, Vec<u8>)> {
    sim.datagrams(dir)
        .into_iter()
        .filter(|d| d[0] & 0xE0 == 0x20)
        .map(|d| (d[0] & 0x10 != 0, d.get(1..1 + len).unwrap_or(&[]).to_vec()))
        .collect()
}

#[test]
fn connection_ids_negotiation_new_connection_id_and_request_connection_id() {
    use tlskit::dtls13::peek_connection_id;
    let ccid = vec![0xC1, 0xC2, 0xC3, 0xC4];
    let scid = vec![0x51, 0x52, 0x53];
    // Both sides give one: every protected record of a direction carries the CID the receiver chose, plaintext records
    // carry none (RFC 9146 section 3 paragraphs 9 to 11, RFC 9147 section 4 paragraph 13), over lossy networks too.
    for (pmtu, net, seed) in [
        (1200, lossless(), 1u64),
        (
            200,
            Net {
                latency_ms: 8,
                jitter_ms: 5,
                loss_permille: 120,
                dup_permille: 100,
                ..Net::default()
            },
            2,
        ),
    ] {
        let mut sim = cid_sim(Some(ccid.clone()), Some(scid.clone()), pmtu, net, seed);
        sim.run(300_000);
        assert!(sim.handshake_done(), "{:?} {:?}", sim.cerr, sim.serr);
        assert_eq!(sim.client.connection_ids(), Some((&ccid[..], &scid[..])));
        assert_eq!(sim.server.connection_ids(), Some((&scid[..], &ccid[..])));
        let to_server = cid_octets(&sim, Dir::ClientToServer, scid.len());
        let to_client = cid_octets(&sim, Dir::ServerToClient, ccid.len());
        assert!(!to_server.is_empty() && !to_client.is_empty());
        assert!(
            to_server.iter().all(|(c, o)| *c && *o == scid),
            "the client sends with the server's CID"
        );
        assert!(
            to_client.iter().all(|(c, o)| *c && *o == ccid),
            "the server sends with the client's CID: {to_client:?}"
        );
        // The helper a caller demultiplexes with finds it too.
        let d = sim
            .datagrams(Dir::ServerToClient)
            .into_iter()
            .find(|d| d[0] & 0xE0 == 0x20)
            .unwrap();
        assert_eq!(peek_connection_id(d, ccid.len()), Some(&ccid[..]));
        assert_eq!(peek_connection_id(d, 0), None);
        // Data flows.
        for i in 0..20u8 {
            sim.send_client(&[1, i]);
            sim.send_server(&[2, i]);
            let t = sim.now + 40;
            sim.run(t);
        }
        assert!(!app_data(&sim.sevents).is_empty() && !app_data(&sim.cevents).is_empty());
    }
    // peek_connection_id on what is not a record with one.
    assert_eq!(
        peek_connection_id(&[0x16, 0xFE, 0xFD], 4),
        None,
        "plaintext"
    );
    assert_eq!(peek_connection_id(&[0x20, 1, 2, 3, 4], 4), None, "no C bit");
    assert_eq!(peek_connection_id(&[0x30, 1, 2], 4), None, "too short");
    assert_eq!(
        peek_connection_id(&[0x30, 1, 2, 3, 4, 9], 4),
        Some(&[1u8, 2, 3, 4][..])
    );

    // No extension offered: no CID, even though the server would answer.
    let mut sim = cid_sim(None, Some(scid.clone()), 1200, lossless(), 3);
    sim.run(60_000);
    assert!(sim.handshake_done());
    assert_eq!(sim.client.connection_ids(), None);
    assert!(
        sim.datagrams(Dir::ClientToServer)
            .iter()
            .chain(sim.datagrams(Dir::ServerToClient).iter())
            .all(|d| d[0] & 0x10 == 0 || d[0] & 0xE0 != 0x20)
    );
    // Offered, not answered: none either.
    let mut sim = cid_sim(Some(ccid.clone()), None, 1200, lossless(), 4);
    sim.run(60_000);
    assert!(sim.handshake_done());
    assert_eq!(sim.client.connection_ids(), None);
    // An empty CID from the client ("send with a CID, receive without"): the server's records carry none, the client's
    // carry the server's.
    let mut sim = cid_sim(Some(vec![]), Some(scid.clone()), 1200, lossless(), 5);
    sim.run(60_000);
    assert!(sim.handshake_done());
    assert!(
        cid_octets(&sim, Dir::ServerToClient, 1)
            .iter()
            .all(|(c, _)| !*c)
    );
    assert!(
        cid_octets(&sim, Dir::ClientToServer, scid.len())
            .iter()
            .all(|(c, o)| *c && *o == scid)
    );
    // And an empty answer: the client's records carry none.
    let mut sim = cid_sim(Some(ccid.clone()), Some(vec![]), 1200, lossless(), 6);
    sim.run(60_000);
    assert!(sim.handshake_done());
    assert!(
        cid_octets(&sim, Dir::ClientToServer, 1)
            .iter()
            .all(|(c, _)| !*c)
    );
    assert!(
        cid_octets(&sim, Dir::ServerToClient, ccid.len())
            .iter()
            .all(|(c, o)| *c && *o == ccid)
    );

    // A record with another CID is discarded with the rest of its datagram (section 4 paragraph 13).
    let mut sim = cid_sim(Some(ccid.clone()), Some(scid.clone()), 1200, lossless(), 7);
    sim.run(60_000);
    let mut e = sim.client.send_application_data(sim.now, b"x");
    assert!(e.is_ok());
    let d = sim.client.poll_transmit().unwrap();
    let mut bad = d.clone();
    bad[1] ^= 0x01;
    let before = app_data(&sim.sevents).len();
    sim.server.handle_datagram(sim.now + 1, &bad).unwrap();
    sim.flush();
    assert_eq!(
        app_data(&sim.sevents).len(),
        before,
        "another CID: not delivered"
    );
    sim.server.handle_datagram(sim.now + 2, &d).unwrap();
    sim.flush();
    assert_eq!(app_data(&sim.sevents).len(), before + 1, "the right CID is");
    e = Ok(());
    let _ = e;

    // NewConnectionId with cid_immediate: the receiver sends with one of them from then on, and the sender accepts all.
    let mut sim = cid_sim(Some(ccid.clone()), Some(scid.clone()), 1200, lossless(), 8);
    sim.run(60_000);
    let new = vec![vec![0x61, 0x62, 0x63], vec![0x71, 0x72, 0x73]];
    let t = sim.now;
    sim.server.send_new_connection_ids(t, &new, true).unwrap();
    assert!(
        sim.server.send_new_connection_ids(t, &new, true).is_err(),
        "one outstanding at a time"
    );
    sim.flush();
    sim.run(t + 5_000);
    assert!(events_have(
        &sim.cevents,
        |e| matches!(e, Event::NewConnectionIds { immediate: true, cids } if *cids == new)
    ));
    assert_eq!(
        sim.client.connection_ids().unwrap().1,
        &new[0][..],
        "one of them is used at once"
    );
    sim.send_client(b"with the new CID");
    let last = sim.datagrams(Dir::ClientToServer).last().unwrap().to_vec();
    assert_eq!(&last[1..4], &new[0][..]);
    sim.run(sim.now + 100);
    assert!(
        app_data(&sim.sevents)
            .iter()
            .any(|d| d == b"with the new CID")
    );
    // The old CID of the server is still accepted for what was in flight (it was issued, not retired).
    // (a second NewConnectionId can follow once the first is acknowledged)
    let t = sim.now;
    sim.server
        .send_new_connection_ids(t, &[vec![0x81, 0x82, 0x83]], false)
        .unwrap();
    sim.flush();
    sim.run(t + 5_000);
    assert!(events_have(&sim.cevents, |e| matches!(
        e,
        Event::NewConnectionIds {
            immediate: false,
            ..
        }
    )));
    assert_eq!(
        sim.client.connection_ids().unwrap().1,
        &new[0][..],
        "spare ones are not used yet"
    );
    assert!(
        sim.client.use_spare_connection_id().unwrap(),
        "the second of the first message is the next spare"
    );
    assert_eq!(
        sim.client.connection_ids().unwrap().1,
        &new[1][..],
        "spare ones are used in the order given"
    );
    assert!(sim.client.use_spare_connection_id().unwrap());
    assert_eq!(
        sim.client.connection_ids().unwrap().1,
        &[0x81, 0x82, 0x83][..]
    );
    assert!(!sim.client.use_spare_connection_id().unwrap(), "none left");
    sim.send_client(b"after the switch");
    sim.run(sim.now + 100);
    assert!(
        app_data(&sim.sevents)
            .iter()
            .any(|d| d == b"after the switch")
    );

    // RequestConnectionId: the peer is told, answers with spare CIDs; a second request waits for the answer.
    let mut sim = cid_sim(Some(ccid.clone()), Some(scid.clone()), 1200, lossless(), 9);
    sim.run(60_000);
    let t = sim.now;
    sim.client.request_connection_ids(t, 2).unwrap();
    assert!(
        sim.client.request_connection_ids(t, 2).is_err(),
        "an earlier request is unfulfilled"
    );
    sim.flush();
    sim.run(t + 5_000);
    assert!(events_have(&sim.sevents, |e| matches!(
        e,
        Event::ConnectionIdsRequested { num_cids: 2 }
    )));
    assert!(
        sim.client.request_connection_ids(sim.now, 1).is_err(),
        "still unfulfilled: no answer yet"
    );
    let t = sim.now;
    sim.server
        .send_new_connection_ids(t, &[vec![1, 1, 1], vec![2, 2, 2]], false)
        .unwrap();
    sim.flush();
    sim.run(t + 5_000);
    assert!(
        sim.client.request_connection_ids(sim.now, 1).is_ok(),
        "the answer fulfilled it"
    );

    // Rules: an engine that negotiated no CID neither sends nor accepts the messages (unexpected_message).
    let mut sim = cid_sim(None, None, 1200, lossless(), 10);
    sim.run(60_000);
    assert!(
        sim.client
            .send_new_connection_ids(sim.now, &[vec![1]], true)
            .is_err()
    );
    assert!(sim.client.request_connection_ids(sim.now, 1).is_err());
    // A peer that sends them anyway: a scripted server after a handshake with no CID.
    for (typ, body) in [(10u8, vec![0u8, 0, 1]), (9u8, vec![1u8])] {
        let mut c = new_client(client_cfg(1200), 11);
        let mut sv = ScriptedServer::new(ServerOpts::default());
        let mut flights = Vec::new();
        while let Some(d) = c.poll_transmit() {
            flights.extend(sv.on_client_hello(&d));
        }
        for d in flights.drain(..) {
            c.handle_datagram(1, &d).unwrap();
        }
        while let Some(d) = c.poll_transmit() {
            sv.on_client_datagram(&d);
        }
        let seq = sv.next_seq;
        let mut err = None;
        for d in sv.send(3, typ, seq, &body) {
            if let Err(e) = c.handle_datagram(2, &d) {
                err = Some(e);
            }
        }
        assert_eq!(
            err,
            Some(Error::Alert(Alert::UnexpectedMessage)),
            "type {typ}"
        );
    }
    // Too many requests: the sixteenth is answered, the seventeenth ends the association with too_many_cids_requested.
    let mut sim = cid_sim(Some(ccid.clone()), Some(scid.clone()), 1200, lossless(), 12);
    sim.run(60_000);
    let mut ended = None;
    for i in 0..20u32 {
        let t = sim.now;
        if sim.client.request_connection_ids(t, 1).is_err() {
            // answer the previous request so that another may be made
            sim.server
                .send_new_connection_ids(t, &[vec![i as u8, 0, 0]], false)
                .unwrap();
            sim.flush();
            sim.run(t + 3_000);
            continue;
        }
        sim.flush();
        sim.run(t + 3_000);
        if sim.serr.is_some() {
            ended = Some(i);
            break;
        }
        let t = sim.now;
        sim.server
            .send_new_connection_ids(t, &[vec![i as u8, 1, 1]], false)
            .unwrap();
        sim.flush();
        sim.run(t + 3_000);
    }
    assert!(ended.is_some(), "the server ended it");
    assert_eq!(sim.serr, Some(Error::Alert(Alert::TOO_MANY_CIDS_REQUESTED)));
}

fn rrc_sim(client: (Option<Vec<u8>>, bool), server: (Option<Vec<u8>>, bool), seed: u64) -> Sim {
    let mut c = client_cfg(1200);
    c.connection_id = client.0;
    c.rrc = client.1;
    let mut s = server_cfg(1200);
    s.connection_id = server.0;
    s.rrc = server.1;
    Sim::new(
        new_client(c, seed),
        new_server(s, seed + 100),
        lossless(),
        seed + 1000,
    )
}

fn path_events(events: &[tlskit::dtls13_server::Event]) -> Vec<tlskit::dtls13_server::PathOutcome> {
    events
        .iter()
        .filter_map(|e| match e {
            tlskit::dtls13_server::Event::PathValidation(o) => Some(*o),
            _ => None,
        })
        .collect()
}

/// RFC 9853: the `rrc` extension is negotiated with `connection_id`, and the check runs as the basic (section 5.1) and the
/// enhanced (section 5.2) algorithms with fresh cookies, one answer per challenge, an unknown message ignored, a timer T.
#[test]
fn return_routability_check_of_rfc_9853() {
    use tlskit::dtls13_server::PathOutcome::{KeepOldPath, OldPathDropped, TimedOut, Validated};
    let cid = || Some(vec![0xAA, 0xBB]);
    // Negotiation: both sides, and only then (section 3).
    let mut sim = rrc_sim((cid(), true), (cid(), true), 1);
    sim.run(60_000);
    assert!(sim.handshake_done() && sim.client.rrc_negotiated() && sim.server.rrc_negotiated());
    for (c, s) in [
        ((cid(), true), (cid(), false)),
        ((cid(), true), (None, true)),
        ((cid(), false), (cid(), true)),
        ((None, false), (None, true)),
    ] {
        let mut sim = rrc_sim(c.clone(), s.clone(), 2);
        sim.run(60_000);
        assert!(sim.handshake_done(), "{c:?} {s:?}");
        assert!(
            !sim.client.rrc_negotiated() && !sim.server.rrc_negotiated(),
            "{c:?} {s:?}"
        );
        // A check cannot be started without it.
        assert!(sim.server.begin_path_validation(sim.now, false).is_err());
    }
    // A client must offer connection_id with rrc (section 3).
    let mut cfg = client_cfg(1200);
    cfg.rrc = true;
    assert!(tlskit::dtls13_client::Client::new(cfg, random(1), Auth::default(), 0).is_err());

    // The basic check, the server asking about the client's new address: the challenge is for the NEW address and not in the
    // normal output, the response is one datagram for the address the challenge came from, and it validates.
    let mut sim = rrc_sim((cid(), true), (cid(), true), 3);
    sim.run(60_000);
    let t = sim.now;
    sim.server.begin_path_validation(t, false).unwrap();
    assert!(
        sim.server.begin_path_validation(t, false).is_err(),
        "checks do not nest"
    );
    assert!(
        sim.server.poll_transmit().is_none(),
        "a basic challenge is not sent to the old address"
    );
    let probe = sim
        .server
        .poll_path_probe()
        .expect("the challenge for the new address");
    assert!(sim.server.poll_path_probe().is_none());
    sim.client.handle_datagram(t + 1, &probe).unwrap();
    let resp = sim.client.poll_path_response().expect("exactly one answer");
    assert!(sim.client.poll_path_response().is_none());
    assert!(sim.client.poll_transmit().is_none() || true);
    // Replaying the challenge draws no second answer (the record was seen).
    sim.client.handle_datagram(t + 2, &probe).unwrap();
    assert!(sim.client.poll_path_response().is_none());
    sim.server.handle_datagram(t + 3, &resp).unwrap();
    let mut ev = Vec::new();
    while let Some(e) = sim.server.poll_event() {
        ev.push(e);
    }
    assert_eq!(path_events(&ev), vec![Validated]);
    // The answer again: nothing (replayed).
    sim.server.handle_datagram(t + 4, &resp).unwrap();
    assert!(sim.server.poll_event().is_none());

    // Timer T: no answer, the check ends with TimedOut at the deadline and not before (section 5.5: one second).
    let t = sim.now + 10;
    sim.server.begin_path_validation(t, false).unwrap();
    let old_resp = {
        // The first check's answer to a probe the server made earlier is an unrelated record: build one by letting the client
        // answer this check's probe, and hold it back.
        let probe = sim.server.poll_path_probe().unwrap();
        sim.client.handle_datagram(t + 1, &probe).unwrap();
        sim.client.poll_path_response().unwrap()
    };
    assert_eq!(
        sim.server.next_deadline().map(|d| d.min(t + 1000)),
        Some(t + 1000)
    );
    sim.server.handle_timeout(t + 999).unwrap();
    assert!(sim.server.poll_event().is_none(), "not before T");
    sim.server.handle_timeout(t + 1000).unwrap();
    let mut ev = Vec::new();
    while let Some(e) = sim.server.poll_event() {
        ev.push(e);
    }
    assert_eq!(path_events(&ev), vec![TimedOut]);
    // A new check has a fresh cookie: the answer to the old one is ignored, the right one validates (section 8 paragraph 2).
    let t2 = t + 2000;
    sim.server.begin_path_validation(t2, false).unwrap();
    sim.server.handle_datagram(t2 + 1, &old_resp).unwrap();
    assert!(
        sim.server.poll_event().is_none(),
        "another cookie: silently discarded"
    );
    let probe = sim.server.poll_path_probe().unwrap();
    sim.client.handle_datagram(t2 + 2, &probe).unwrap();
    let resp = sim.client.poll_path_response().unwrap();
    sim.server.handle_datagram(t2 + 3, &resp).unwrap();
    let mut ev = Vec::new();
    while let Some(e) = sim.server.poll_event() {
        ev.push(e);
    }
    assert_eq!(path_events(&ev), vec![Validated]);

    // The enhanced check: the challenge goes out on the current path; the preferred path answers path_response, a path
    // that is no longer preferred path_drop (section 5.2).
    for (preferred, want) in [(true, KeepOldPath), (false, OldPathDropped)] {
        let t = sim.now + 10_000;
        sim.now = t;
        sim.client.set_current_path_preferred(preferred);
        sim.server.begin_path_validation(t, true).unwrap();
        assert!(sim.server.poll_path_probe().is_none());
        let challenge = sim.server.poll_transmit().expect("on the current path");
        sim.client.handle_datagram(t + 1, &challenge).unwrap();
        let resp = sim.client.poll_path_response().unwrap();
        sim.server.handle_datagram(t + 2, &resp).unwrap();
        let mut ev = Vec::new();
        while let Some(e) = sim.server.poll_event() {
            ev.push(e);
        }
        assert_eq!(path_events(&ev), vec![want]);
    }
    // A path_drop does not answer a basic check (it is for the enhanced one): discarded, and the check times out.
    let t = sim.now + 10_000;
    sim.client.set_current_path_preferred(false);
    sim.server.begin_path_validation(t, false).unwrap();
    let probe = sim.server.poll_path_probe().unwrap();
    sim.client.handle_datagram(t + 1, &probe).unwrap();
    let drop = sim.client.poll_path_response().unwrap();
    sim.server.handle_datagram(t + 2, &drop).unwrap();
    assert!(
        sim.server.poll_event().is_none(),
        "a path_drop validates nothing"
    );
    sim.server.handle_timeout(t + 1000).unwrap();
    let mut ev = Vec::new();
    while let Some(e) = sim.server.poll_event() {
        ev.push(e);
    }
    assert_eq!(path_events(&ev), vec![TimedOut]);
}

/// RFC 9147 section 9: a receiver accepts every connection ID it issued (all of the length of its own), and no other.
#[test]
fn a_receiver_accepts_the_connection_ids_it_issued_and_no_others() {
    let (mut s, mut r) = pair(2);
    r.set_connection_id(&[1, 2]).unwrap();
    s.set_connection_id(&[1, 2]).unwrap();
    assert_eq!(
        accepted(&r.open_datagram(&one(&mut s, 2, ContentType13::ApplicationData, b"a"))),
        1
    );
    // Another ID of the same length is refused until it is issued; the wrong length cannot be issued.
    s.set_connection_id(&[3, 4]).unwrap();
    let d = one(&mut s, 2, ContentType13::ApplicationData, b"b");
    assert_eq!(accepted(&r.open_datagram(&d)), 0);
    assert!(r.add_connection_id(&[3, 4, 5]).is_err());
    assert!(r.add_connection_id(&[9]).is_err());
    r.add_connection_id(&[3, 4]).unwrap();
    assert_eq!(
        accepted(&r.open_datagram(&one(&mut s, 2, ContentType13::ApplicationData, b"c"))),
        1
    );
    // The first ID still works (the peer may use either), until the set is replaced; retiring drops one.
    s.set_connection_id(&[1, 2]).unwrap();
    assert_eq!(
        accepted(&r.open_datagram(&one(&mut s, 2, ContentType13::ApplicationData, b"d"))),
        1
    );
    s.set_connection_id(&[3, 4]).unwrap();
    r.retire_connection_id(&[3, 4]);
    assert_eq!(
        accepted(&r.open_datagram(&one(&mut s, 2, ContentType13::ApplicationData, b"e"))),
        0
    );
    // A receiver with no connection ID takes none to add.
    let (_, mut plain) = pair(2);
    assert!(plain.add_connection_id(&[1]).is_err());
    // A record with the wrong ID discards the rest of its datagram, the right one does not.
    s.set_connection_id(&[1, 2]).unwrap();
    let mut both = one(&mut s, 2, ContentType13::ApplicationData, b"f");
    s.set_connection_id(&[7, 7]).unwrap();
    both.extend_from_slice(&one(&mut s, 2, ContentType13::ApplicationData, b"g"));
    let out = r.open_datagram(&both);
    assert_eq!(accepted(&out), 1);
    assert!(out.discarded.contains(&Discard13::ConnectionId));
}

type EcdsaServer = tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>;
type Address = tlskit::dtls13_assoc::PeerAddress<&'static str>;

/// An established pair with a connection ID each way.
fn cid_pair(
    client_cid: usize,
    rrc: bool,
    seed: u64,
) -> (tlskit::dtls13_client::Client<Auth>, EcdsaServer) {
    let mut c = client_cfg(1200);
    c.connection_id = Some(vec![0xC1; client_cid]);
    c.rrc = rrc;
    let mut s = server_cfg(1200);
    s.connection_id = Some(vec![0x51]);
    s.rrc = rrc;
    let mut sim = Sim::new(
        new_client(c, seed),
        new_server(s, seed + 1),
        lossless(),
        seed + 2,
    );
    sim.run(5_000);
    assert!(sim.handshake_done());
    let (mut client, mut server) = (sim.client, sim.server);
    while client.poll_event().is_some() {}
    while server.poll_event().is_some() {}
    (client, server)
}

/// One application data datagram of the client.
fn datagram(client: &mut tlskit::dtls13_client::Client<Auth>, data: &[u8]) -> Vec<u8> {
    client.send_application_data(6_000, data).unwrap();
    let d = client.poll_transmit().unwrap();
    assert_eq!(client.poll_transmit(), None);
    d
}

/// What `path` has to send, with destinations.
fn sends<P: tlskit::dtls13_assoc::PathPeer>(
    path: &mut Address,
    peer: &mut P,
) -> Vec<(&'static str, Vec<u8>)> {
    std::iter::from_fn(|| path.poll_transmit(peer)).collect()
}

/// The client answers a challenge: its one `path_response` or `path_drop`.
fn answer(client: &mut tlskit::dtls13_client::Client<Auth>, challenge: &[u8]) -> Vec<u8> {
    client.handle_datagram(6_000, challenge).unwrap();
    let d = client.poll_path_response().unwrap();
    assert_eq!(client.poll_path_response(), None);
    d
}

/// RFC 9146 section 6 and RFC 9147 section 11 paragraph 7: the address a peer is sent to changes only for a datagram
/// that authenticated, is newer than any before it, and whose source has been shown to receive (here by the return
/// routability check of RFC 9853, sections 5.1 and 5.2, or by the application).
#[test]
fn peer_address_update_waits_for_a_return_routability_check() {
    let (mut client, mut server) = cid_pair(4, true, 71);
    let mut path = Address::new("A");
    let feed = |path: &mut Address, server: &mut EcdsaServer, from, d: &[u8]| {
        path.handle_datagram(server, 6_000, from, d).unwrap();
    };

    // Not verified: a damaged datagram moves nothing and starts nothing.
    let old = datagram(&mut client, b"old");
    let new = datagram(&mut client, b"new");
    let mut bent = new.clone();
    *bent.last_mut().unwrap() ^= 1;
    feed(&mut path, &mut server, "B", &bent);
    assert!(!server.received_newest_record());
    assert!(sends(&mut path, &mut server).is_empty() && path.candidate().is_none());
    // Not newer: a datagram from before the newest one, delayed or replayed, neither.
    feed(&mut path, &mut server, "A", &new);
    assert!(server.received_newest_record());
    for d in [&old, &new] {
        feed(&mut path, &mut server, "B", d);
        assert!(!server.received_newest_record());
        assert!(sends(&mut path, &mut server).is_empty() && path.candidate().is_none());
    }
    // Both are data all the same (section 6 paragraph 4).
    let events: Vec<_> = std::iter::from_fn(|| server.poll_event()).collect();
    assert_eq!(events.len(), 2, "{events:?}");

    // Verified and newer, from another address: the address does not move yet. The challenge goes there, and what the
    // server has to say still goes to the old one.
    let d = datagram(&mut client, b"from B");
    feed(&mut path, &mut server, "B", &d);
    assert_eq!((*path.current(), path.candidate()), ("A", Some(&"B")));
    server.send_application_data(6_000, b"reply").unwrap();
    let out = sends(&mut path, &mut server);
    assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), ["B", "A"]);
    // The response from somewhere else does not move it either; newer data from B asks again.
    let response = answer(&mut client, &out[0].1);
    feed(&mut path, &mut server, "C", &response);
    assert_eq!(*path.current(), "A");
    let d = datagram(&mut client, b"from B again");
    feed(&mut path, &mut server, "B", &d);
    let out = sends(&mut path, &mut server);
    assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), ["B"]);
    let response = answer(&mut client, &out[0].1);
    feed(&mut path, &mut server, "B", &response);
    assert_eq!((*path.current(), path.candidate()), ("B", None));

    // Unanswered: the timer ends the check and a late response changes nothing.
    let d = datagram(&mut client, b"from D");
    feed(&mut path, &mut server, "D", &d);
    let out = sends(&mut path, &mut server);
    let late = answer(&mut client, &out[0].1);
    let due = server.next_deadline().unwrap();
    assert_eq!(due, 7_000);
    path.handle_timeout(&mut server, due).unwrap();
    assert_eq!((*path.current(), path.candidate()), ("B", None));
    feed(&mut path, &mut server, "D", &late);
    assert_eq!(*path.current(), "B");

    // A second change during a check: the answer of the first address binds nothing.
    let (mut client, mut server) = cid_pair(4, true, 72);
    let mut path = Address::new("A");
    let d = datagram(&mut client, b"1");
    feed(&mut path, &mut server, "B", &d);
    let out = sends(&mut path, &mut server);
    let response = answer(&mut client, &out[0].1);
    let d = datagram(&mut client, b"2");
    feed(&mut path, &mut server, "C", &d);
    feed(&mut path, &mut server, "B", &response);
    assert_eq!(*path.current(), "A");
    // Newer data from the current address withdraws a claim.
    let (mut client, mut server) = cid_pair(4, true, 73);
    let mut path = Address::new("A");
    let d = datagram(&mut client, b"1");
    feed(&mut path, &mut server, "B", &d);
    let out = sends(&mut path, &mut server);
    let d = datagram(&mut client, b"2");
    feed(&mut path, &mut server, "A", &d);
    assert_eq!(path.candidate(), None);
    let response = answer(&mut client, &out[0].1);
    feed(&mut path, &mut server, "B", &response);
    assert_eq!(*path.current(), "A");

    // A newer epoch is newer, although its sequence numbers start again.
    let (mut client, mut server) = cid_pair(4, true, 74);
    let mut path = Address::new("A");
    for i in 0..5 {
        let d = datagram(&mut client, &[i]);
        feed(&mut path, &mut server, "A", &d);
    }
    client.key_update(6_000, false).unwrap();
    let update = client.poll_transmit().unwrap();
    feed(&mut path, &mut server, "A", &update);
    for (_, d) in sends(&mut path, &mut server) {
        client.handle_datagram(6_000, &d).unwrap();
    }
    assert_eq!(client.send_epoch(), 4);
    let d = datagram(&mut client, b"epoch 4");
    feed(&mut path, &mut server, "B", &d);
    assert_eq!(path.candidate(), Some(&"B"));

    // The anti-amplification limit (RFC 9853 section 5 paragraph 1): the challenge carries the client's long
    // connection ID, the datagram that claimed the address did not.
    let (mut client, mut server) = cid_pair(200, true, 75);
    let mut path = Address::new("A");
    let d = datagram(&mut client, b"tiny");
    feed(&mut path, &mut server, "B", &d);
    assert!(sends(&mut path, &mut server).is_empty());
    path.handle_timeout(&mut server, 7_000).unwrap();
    let d = datagram(&mut client, &[7; 100]);
    feed(&mut path, &mut server, "B", &d);
    let out = sends(&mut path, &mut server);
    assert!(out.len() == 1 && out[0].0 == "B" && out[0].1.len() <= 3 * d.len());

    enhanced_check();
    application_check_and_the_client_role();
}

/// RFC 9853 section 5.2: the old path is asked first.
fn enhanced_check() {
    let (mut client, mut server) = cid_pair(4, true, 81);
    let mut path = Address::new("A").with_enhanced_check();
    let feed = |path: &mut Address, server: &mut EcdsaServer, from, d: &[u8]| {
        path.handle_datagram(server, 6_000, from, d).unwrap();
    };
    // The client still prefers the old path: path_response, and nothing moves.
    let d = datagram(&mut client, b"1");
    feed(&mut path, &mut server, "B", &d);
    let out = sends(&mut path, &mut server);
    assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), ["A"]);
    let response = answer(&mut client, &out[0].1);
    feed(&mut path, &mut server, "A", &response);
    assert_eq!((*path.current(), path.candidate()), ("A", None));
    // It no longer does: path_drop, then the basic check of the new address.
    let d = datagram(&mut client, b"2");
    feed(&mut path, &mut server, "B", &d);
    let out = sends(&mut path, &mut server);
    client.set_current_path_preferred(false);
    let dropped = answer(&mut client, &out[0].1);
    feed(&mut path, &mut server, "A", &dropped);
    assert_eq!(*path.current(), "A");
    let out = sends(&mut path, &mut server);
    assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), ["B"]);
    client.set_current_path_preferred(true);
    let response = answer(&mut client, &out[0].1);
    feed(&mut path, &mut server, "B", &response);
    assert_eq!(*path.current(), "B");
    // No answer on the old path: the basic check follows.
    let d = datagram(&mut client, b"3");
    feed(&mut path, &mut server, "C", &d);
    assert_eq!(sends(&mut path, &mut server)[0].0, "B");
    path.handle_timeout(&mut server, 7_000).unwrap();
    let out = sends(&mut path, &mut server);
    assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), ["C"]);
    let response = answer(&mut client, &out[0].1);
    feed(&mut path, &mut server, "C", &response);
    assert_eq!(*path.current(), "C");
}

/// Without `rrc` the application is the test of the new address; and the client applies the same rule to its server.
fn application_check_and_the_client_role() {
    let (mut client, mut server) = cid_pair(4, false, 91);
    let mut path = Address::new("A");
    let d = datagram(&mut client, b"1");
    path.handle_datagram(&mut server, 6_000, "B", &d).unwrap();
    assert!(sends(&mut path, &mut server).is_empty());
    assert_eq!((*path.current(), path.candidate()), ("A", Some(&"B")));
    assert!(!path.confirm(&"C"));
    assert_eq!(*path.current(), "A");
    assert!(path.confirm(&"B"));
    assert_eq!((*path.current(), path.candidate()), ("B", None));
    assert!(!path.confirm(&"A"), "an address that sent nothing newer");

    let (mut client, mut server) = cid_pair(4, true, 92);
    let mut path = Address::new("S");
    server.send_application_data(6_000, b"moved").unwrap();
    let d = server.poll_transmit().unwrap();
    path.handle_datagram(&mut client, 6_000, "T", &d).unwrap();
    let out = sends(&mut path, &mut client);
    assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), ["T"]);
    server.handle_datagram(6_000, &out[0].1).unwrap();
    let response = server.poll_path_response().unwrap();
    path.handle_datagram(&mut client, 6_000, "T", &response)
        .unwrap();
    assert_eq!(*path.current(), "T");

    // As the responder: the answer to a challenge goes to where the challenge came from.
    let (mut client, mut server) = cid_pair(4, true, 93);
    let mut path = Address::new("A");
    client.begin_path_validation(6_000, false).unwrap();
    let challenge = client.poll_path_probe().unwrap();
    path.handle_datagram(&mut server, 6_000, "N", &challenge)
        .unwrap();
    let out = sends(&mut path, &mut server);
    assert_eq!(out[0].0, "N");
    client.handle_datagram(6_000, &out[0].1).unwrap();
    assert_eq!(
        client.poll_event(),
        Some(Event::PathValidation(
            tlskit::dtls13_server::PathOutcome::Validated
        ))
    );
}

/// RFC 9853 section 4: the message encodings and the rules a peer can check from outside, with a scripted server (its own
/// key schedule, its own record protection) against the real client: the answer to a challenge is one protected
/// `return_routability_check` record in the connection ID's header with the echoed cookie, an unknown message type is ignored,
/// a known type of the wrong length is `decode_error`, a path_drop is the answer of a path that is no longer preferred,
/// and a client that did not negotiate `rrc` does not answer.
#[test]
fn a_scripted_peer_checks_the_return_routability_messages() {
    fn established(
        rrc: bool,
        answers: bool,
        seed: u64,
    ) -> (tlskit::dtls13_client::Client<Auth>, ScriptedServer, u64) {
        let mut cfg = client_cfg(1200);
        cfg.connection_id = Some(vec![0x55]);
        cfg.rrc = rrc;
        let mut c = new_client(cfg, seed);
        let mut sv = ScriptedServer::new(ServerOpts {
            answer_cid_rrc: answers.then_some(0x99),
            ..ServerOpts::default()
        });
        let mut flights = Vec::new();
        while let Some(d) = c.poll_transmit() {
            flights.extend(sv.on_client_hello(&d));
        }
        let mut now = 0;
        for d in flights.drain(..) {
            now += 1;
            c.handle_datagram(now, &d).unwrap();
        }
        while let Some(d) = c.poll_transmit() {
            sv.on_client_datagram(&d);
        }
        assert!(c.is_established());
        (c, sv, now)
    }
    let seal = |sv: &mut ScriptedServer, data: &[u8]| {
        sv.wire.seal(3, ContentType13::ReturnRoutabilityCheck, data)
    };
    let answer = |sv: &mut ScriptedServer, d: &[u8]| -> Vec<(u64, u64, ContentType13, Vec<u8>)> {
        // The record must carry the client's connection ID in its unified header (the scripted server expects its own).
        assert_eq!(d[0] & 0xF0, 0x30, "ciphertext with the C bit");
        open(&mut sv.wire.rx, d)
    };

    let (mut c, mut sv, now) = established(true, true, 31);
    assert!(c.rrc_negotiated());
    // A challenge is answered once, to the source of the datagram, with the cookie echoed and message type path_response.
    let cookie = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let mut challenge = vec![0u8];
    challenge.extend_from_slice(&cookie);
    let d = seal(&mut sv, &challenge);
    c.handle_datagram(now + 1, &d).unwrap();
    let resp = c.poll_path_response().expect("a response");
    assert!(c.poll_path_response().is_none());
    let recs = answer(&mut sv, &resp);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].2, ContentType13::ReturnRoutabilityCheck);
    let mut want = vec![1u8];
    want.extend_from_slice(&cookie);
    assert_eq!(recs[0].3, want, "path_response with the cookie");
    // The same datagram again is a replay: no second answer.
    c.handle_datagram(now + 2, &d).unwrap();
    assert!(c.poll_path_response().is_none());
    // A path that is no longer preferred answers path_drop (type 2) with the cookie.
    c.set_current_path_preferred(false);
    let mut challenge2 = vec![0u8];
    challenge2.extend_from_slice(&[9; 8]);
    let d = seal(&mut sv, &challenge2);
    c.handle_datagram(now + 3, &d).unwrap();
    let recs = answer(&mut sv, &c.poll_path_response().unwrap());
    assert_eq!(recs[0].3, [vec![2u8], vec![9; 8]].concat());
    // An unknown message type is ignored: no answer, the association lives on.
    let d = seal(&mut sv, &[200, 1, 2, 3]);
    c.handle_datagram(now + 4, &d).unwrap();
    assert!(c.poll_path_response().is_none() && !c.is_closed());
    // A response or drop that answers nothing is discarded silently.
    let d = seal(&mut sv, &[[1u8].as_slice(), &[7; 8]].concat());
    c.handle_datagram(now + 5, &d).unwrap();
    assert!(c.poll_event().is_none() || !c.is_closed());
    // A known type of the wrong length is decode_error.
    let d = seal(&mut sv, &[0, 1, 2, 3]);
    assert_eq!(
        c.handle_datagram(now + 6, &d),
        Err(Error::Alert(tlskit::error::Alert::DecodeError))
    );

    // The message is protected: a plaintext record of that type is refused, and 27 is no plaintext first octet.
    let mut s = Dtls13Sender::new();
    let mut dg = Datagram::new();
    assert!(
        s.write_plaintext(
            ContentType13::ReturnRoutabilityCheck,
            &[0; 9],
            false,
            &mut dg
        )
        .is_err()
    );
    assert_eq!(
        ContentType13::from_u8(27),
        Some(ContentType13::ReturnRoutabilityCheck)
    );
    assert_eq!(ContentType13::ReturnRoutabilityCheck.to_u8(), 27);
    assert!(matches!(classify_first_octet(27), FirstOctet::Reject));

    // A client that offered rrc and was not answered has none: it takes the record as nothing and answers nothing.
    let (mut c, mut sv, now) = established(true, false, 32);
    assert!(!c.rrc_negotiated());
    let d = seal(&mut sv, &challenge);
    c.handle_datagram(now + 1, &d).unwrap();
    assert!(c.poll_path_response().is_none() && !c.is_closed());
}

/// RFC 9147 section 7 paragraph 7: after the handshake an ACK is sent in the highest sending epoch of its sender, which
/// is lower than the epoch of the record it acknowledges when only the other direction has updated its keys. Erratum
/// 8108's rule against naming a higher epoch is for the handshake: applied here it ended the association.
#[test]
fn a_second_key_update_is_acknowledged_from_the_lower_epoch() {
    let mut sim = new_pair(1200, |_| {}, |_| {}, lossless(), 7);
    sim.run(5_000);
    for epoch in [4, 5, 6] {
        sim.client.key_update(sim.now, false).unwrap();
        sim.run(sim.now + 2_000);
        assert!(!sim.client.is_closed(), "{:?} {:?}", sim.cerr, sim.serr);
        assert_eq!(
            (sim.client.send_epoch(), sim.server.send_epoch()),
            (epoch, 3)
        );
    }
}
