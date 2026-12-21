//! The CBC-HMAC suites of the TLS 1.2 client against the scripted server (`tests/tls12_support`), over the record
//! layer. Sources and mutation checks are in `docs/notes/cbc12.md`.

#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

mod common;
mod tls12_support;

use common::Rng;
use tls12_support::*;
use tlskit::record::{
    ContentType, HandshakeBuffer as Reassembly, MacAlg, Received, Tls12Protection, Tls12Receiver,
    Tls12Sender, Tls12WriteKeys,
};
use tlskit::tls12::{Client, Config, Event};
use tlskit::tls12_msg::CipherSuite;
use tlskit::{Alert, Error};

/// Every CBC-HMAC suite: code, name, AES key length, MAC.
const CBC: [(u16, &str, usize, MacAlg); 8] = [
    (0xc009, "ECDHE-ECDSA-AES128-SHA", 16, MacAlg::Sha1),
    (0xc00a, "ECDHE-ECDSA-AES256-SHA", 32, MacAlg::Sha1),
    (0xc013, "ECDHE-RSA-AES128-SHA", 16, MacAlg::Sha1),
    (0xc014, "ECDHE-RSA-AES256-SHA", 32, MacAlg::Sha1),
    (0xc023, "ECDHE-ECDSA-AES128-SHA256", 16, MacAlg::Sha256),
    (0xc024, "ECDHE-ECDSA-AES256-SHA384", 32, MacAlg::Sha384),
    (0xc027, "ECDHE-RSA-AES128-SHA256", 16, MacAlg::Sha256),
    (0xc028, "ECDHE-RSA-AES256-SHA384", 32, MacAlg::Sha384),
];

fn protection(suite: u16) -> Tls12Protection {
    let (_, _, aes_key_len, mac) = CBC.iter().copied().find(|c| c.0 == suite).unwrap();
    Tls12Protection::AesCbcHmac { aes_key_len, mac }
}

fn entropy(seed: u64) -> Box<dyn tlskit::record::Entropy + Send> {
    let mut rng = Rng(seed);
    Box::new(move |out: &mut [u8]| out.copy_from_slice(&rng.bytes(out.len())))
}

fn keys(suite: u16, mac: &[u8], k: &(Vec<u8>, Vec<u8>)) -> Tls12WriteKeys {
    Tls12WriteKeys::new(protection(suite), mac, &k.0, &k.1).unwrap()
}

fn config(suite: u16, ems: bool) -> Config {
    Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite(suite)],
        require_extended_master_secret: ems,
        ..Config::default()
    }
}

fn read_all(rx: &mut Tls12Receiver, bytes: &mut Vec<u8>) -> Vec<Received> {
    let mut out = Vec::new();
    while let Ok((r, n)) = rx.read(bytes) {
        bytes.drain(..n);
        out.push(r);
    }
    out
}

struct Peer {
    server: Server,
    tx: Tls12Sender,
    rx: Tls12Receiver,
    /// The client's Finished record as it went on the wire (sequence number 0 under the client write keys).
    finished_record: Vec<u8>,
}

/// A whole handshake over records; `ems` says whether the server agrees to the extended master secret (and the
/// client insists on it) or neither does.
fn connect(suite: u16, group: u16, ems: bool, seed: u64) -> (Client<TestAuth>, Peer) {
    let mut client = Client::new(config(suite, ems), random(seed), TestAuth::default()).unwrap();
    let mut server = Server::new(suite, group);
    server.ems = ems;
    let mut tx = Tls12Sender::new();
    tx.set_entropy(entropy(seed ^ 0x5eed));
    let mut peer = Peer {
        server,
        tx,
        rx: Tls12Receiver::new(),
        finished_record: Vec::new(),
    };
    let mut bytes = client.take_output();
    let recs = read_all(&mut peer.rx, &mut bytes);
    assert_eq!(recs.len(), 1);
    let ch = recs[0].data.clone();
    let flight = peer.server.hello_flight(&ch);
    let mut wire = Vec::new();
    for m in &flight {
        peer.tx.write(ContentType::Handshake, m, &mut wire).unwrap();
    }
    client.handle_input(&wire).unwrap();
    assert!(client.poll_event().is_none());
    let mut bytes = client.take_output();
    let mut re = Reassembly::new();
    let mut cke = Vec::new();
    let mut finished = None;
    let mut saw_ccs = false;
    while let Ok((r, n)) = peer.rx.read(&bytes) {
        if saw_ccs {
            peer.finished_record = bytes[..n].to_vec();
        }
        bytes.drain(..n);
        match r.content_type {
            ContentType::Handshake => {
                re.push(&r.data).unwrap();
                while let Some(m) = re.next_message().unwrap() {
                    if saw_ccs {
                        finished = Some(m.encoded);
                    } else {
                        cke.push(m.encoded);
                    }
                }
            }
            ContentType::ChangeCipherSpec => {
                peer.server.client_keys(&cke).unwrap();
                peer.rx
                    .install(&keys(
                        suite,
                        &peer.server.client_mac,
                        &peer.server.client_write,
                    ))
                    .unwrap();
                saw_ccs = true;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(
        bytes.is_empty() && saw_ccs,
        "the Finished decrypts under the CBC keys"
    );
    let server_finished = peer.server.client_finished(&finished.unwrap()).unwrap();
    let mut wire = Vec::new();
    peer.tx
        .write(ContentType::ChangeCipherSpec, &[1], &mut wire)
        .unwrap();
    peer.tx
        .install(&keys(
            suite,
            &peer.server.server_mac,
            &peer.server.server_write,
        ))
        .unwrap();
    peer.tx
        .write(ContentType::Handshake, &server_finished, &mut wire)
        .unwrap();
    client.handle_input(&wire).unwrap();
    assert_eq!(client.poll_event(), Some(Event::HandshakeComplete));
    assert!(client.is_established());
    assert_eq!(client.handshake().cipher_suite(), Some(CipherSuite(suite)));
    (client, peer)
}

fn group_for(suite: u16, i: usize) -> u16 {
    [X25519, P256, P384][(usize::from(suite as u8) + i) % 3]
}

/// The suites of the ClientHello in `bytes` (one plaintext handshake record).
fn hello_suites(bytes: &[u8]) -> Vec<u16> {
    assert_eq!(bytes[0], 22);
    let b = &bytes[5 + 4..];
    let sl = usize::from(b[34]);
    let i = 35 + sl;
    let cl = usize::from(u16::from_be_bytes([b[i], b[i + 1]]));
    (0..cl / 2)
        .map(|k| u16::from_be_bytes([b[i + 2 + 2 * k], b[i + 3 + 2 * k]]))
        .collect()
}

#[test]
fn cbc_hmac_suites() {
    // Every CBC suite, every group, extended master secret on and off, application data both ways, a message over
    // the record limit, then close_notify.
    for (suite, name, ..) in CBC {
        for (i, ems) in [true, false].into_iter().enumerate() {
            let group = group_for(suite, i);
            let (mut client, mut peer) = connect(suite, group, ems, u64::from(suite) + i as u64);
            assert_eq!(client.handshake().extended_master_secret(), ems, "{name}");
            client.send_application_data(b"ping").unwrap();
            let big = vec![0x42u8; 40_000];
            client.send_application_data(&big).unwrap();
            let mut bytes = client.take_output();
            let recs = read_all(&mut peer.rx, &mut bytes);
            assert!(bytes.is_empty(), "{name}");
            assert!(
                recs.iter()
                    .all(|r| r.content_type == ContentType::ApplicationData)
            );
            let got: Vec<u8> = recs.iter().flat_map(|r| r.data.clone()).collect();
            assert_eq!(got, [b"ping".to_vec(), big.clone()].concat(), "{name}");
            let mut wire = Vec::new();
            peer.tx
                .write(ContentType::ApplicationData, b"pong", &mut wire)
                .unwrap();
            peer.tx
                .write(ContentType::ApplicationData, &big, &mut wire)
                .unwrap();
            client.handle_input(&wire).unwrap();
            let mut data = Vec::new();
            while let Some(Event::ApplicationData(d)) = client.poll_event() {
                data.extend(d);
            }
            assert_eq!(data, [b"pong".to_vec(), big].concat(), "{name}");
            client.close().unwrap();
            let mut bytes = client.take_output();
            let recs = read_all(&mut peer.rx, &mut bytes);
            assert_eq!(recs.len(), 1);
            assert_eq!(
                (recs[0].content_type, recs[0].data.as_slice()),
                (ContentType::Alert, &[1u8, 0][..])
            );
            let mut wire = Vec::new();
            peer.tx
                .write(ContentType::Alert, &[1, 0], &mut wire)
                .unwrap();
            client.handle_input(&wire).unwrap();
            assert_eq!(client.poll_event(), Some(Event::Closed));
        }
    }
}

#[test]
fn cbc_hmac_split_input_and_every_group() {
    // One octet at a time, and the three groups, on one suite per MAC.
    for suite in [0xc013u16, 0xc027, 0xc024] {
        for group in [X25519, P256, P384] {
            let (mut client, mut peer) = connect(suite, group, true, 9);
            let mut wire = Vec::new();
            peer.tx
                .write(ContentType::ApplicationData, b"drip", &mut wire)
                .unwrap();
            for b in &wire {
                client.handle_input(std::slice::from_ref(b)).unwrap();
            }
            assert_eq!(
                client.poll_event(),
                Some(Event::ApplicationData(b"drip".to_vec()))
            );
        }
    }
}

#[test]
fn cbc_hmac_offered_last_and_only_when_enabled() {
    let hello = |cfg: Config| {
        let mut c = Client::new(cfg, random(1), TestAuth::default()).unwrap();
        hello_suites(&c.take_output())
    };
    let default = hello(Config::default());
    assert!(
        CBC.iter().all(|c| !default.contains(&c.0)),
        "no CBC suite by default"
    );
    let enabled = hello(Config::default().with_cbc_suites());
    let n = default.len();
    assert_eq!(
        &enabled[..n],
        &default[..],
        "the AEAD suites keep their places"
    );
    assert_eq!(enabled.len(), n + CBC.len());
    let mut tail = enabled[n..].to_vec();
    tail.sort_unstable();
    let mut all: Vec<u16> = CBC.iter().map(|c| c.0).collect();
    all.sort_unstable();
    assert_eq!(
        tail, all,
        "every CBC suite is offered, after every AEAD suite"
    );
    // Idempotent.
    assert_eq!(
        Config::default()
            .with_cbc_suites()
            .with_cbc_suites()
            .cipher_suites,
        Config::default().with_cbc_suites().cipher_suites
    );
}

#[test]
fn cbc_hmac_suite_table_and_key_block() {
    use tlskit::tls12::derive_key_block;
    use tlskit::tls12_msg::{Bulk, PrfHash};
    for (suite, name, aes, mac) in CBC {
        let p = CipherSuite(suite).params().expect(name);
        assert_eq!(p.bulk.key_len(), aes, "{name}");
        assert_eq!(p.bulk.mac_key_len(), mac.len(), "{name}");
        assert_eq!(
            p.bulk.fixed_iv_len(),
            0,
            "{name}: no fixed IV in TLS 1.2 CBC"
        );
        let want = if matches!(mac, MacAlg::Sha384) {
            PrfHash::Sha384
        } else {
            PrfHash::Sha256
        };
        assert_eq!(p.prf, want, "{name}");
        // The key block against the scripted server's own derivation.
        let mut server = Server::new(suite, X25519);
        let master = [0x11u8; 48];
        let (cr, sr) = ([0x22u8; 32], [0x33u8; 32]);
        let seed = [&sr[..], &cr[..]].concat();
        let (k, _) = suite_lens(suite);
        let m = suite_mac_len(suite);
        let kb = tls_prf(
            suite_sha384(suite),
            &master,
            b"key expansion",
            &seed,
            2 * (m + k),
        );
        let (c, s) = derive_key_block(CipherSuite(suite), p.bulk, p.prf, &master, &cr, &sr);
        assert_eq!(c.mac_key(), &kb[..m], "{name}");
        assert_eq!(s.mac_key(), &kb[m..2 * m], "{name}");
        assert_eq!(c.key(), &kb[2 * m..2 * m + k], "{name}");
        assert_eq!(s.key(), &kb[2 * m + k..2 * m + 2 * k], "{name}");
        assert!(c.fixed_iv().is_empty() && s.fixed_iv().is_empty());
        let _ = (&mut server, Bulk::Aes128Gcm);
    }
    // The code points, as RFC 8422 section 6 and RFC 5289 section 3.1 print them.
    assert_eq!(CipherSuite::ECDHE_ECDSA_AES_128_CBC_SHA.0, 0xc009);
    assert_eq!(CipherSuite::ECDHE_RSA_AES_256_CBC_SHA384.0, 0xc028);
}

#[test]
fn cbc_hmac_explicit_iv_is_fresh_per_record() {
    // The client draws every explicit IV from the caller's random source: two records of one plaintext differ in
    // their first 16 octets, and the IV is not the same stream position twice.
    for suite in [0xc013u16, 0xc023, 0xc028] {
        let (mut client, _peer) = connect(suite, X25519, true, 5);
        client.send_application_data(b"same").unwrap();
        client.send_application_data(b"same").unwrap();
        let wire = client.take_output();
        let l1 = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        let (a, b) = (&wire[..l1], &wire[l1..]);
        assert_eq!(a.len(), b.len());
        assert_ne!(a[5..21], b[5..21], "explicit IVs differ");
        assert_ne!(a[21..], b[21..], "ciphertexts differ");
    }
}

#[test]
fn cbc_hmac_tamper_server_record_every_bit() {
    // Every bit of the fragment of a protected record from the server (explicit IV, ciphertext with the MAC and
    // padding inside): one uniform bad_record_mac, a fatal alert out, nothing delivered. The record header: no
    // application data is ever delivered from it.
    for suite in [0xc009u16, 0xc027, 0xc024] {
        let mut probe = Rng(1);
        let msg = probe.bytes(5);
        let (_, mut peer0) = connect(suite, X25519, true, 3);
        let mut clean = Vec::new();
        peer0
            .tx
            .write(ContentType::ApplicationData, &msg, &mut clean)
            .unwrap();
        {
            let (mut client, _) = connect(suite, X25519, true, 3);
            client.handle_input(&clean).unwrap();
            assert_eq!(
                client.poll_event(),
                Some(Event::ApplicationData(msg.clone()))
            );
        }
        // The first suite takes every bit; the others every fifth (a handshake per bit is the cost).
        let step = if suite == 0xc009 { 1 } else { 5 };
        for bit in (0..clean.len() * 8).step_by(step) {
            let (mut client, mut peer) = connect(suite, X25519, true, 3);
            let mut wire = Vec::new();
            peer.tx
                .write(ContentType::ApplicationData, &msg, &mut wire)
                .unwrap();
            assert_eq!(wire, clean, "the peer's IV stream is deterministic");
            wire[bit / 8] ^= 1 << (bit % 8);
            let r = client.handle_input(&wire);
            if bit >= 5 * 8 {
                assert_eq!(
                    r,
                    Err(Error::Alert(Alert::BadRecordMac)),
                    "suite {suite:#06x} bit {bit}"
                );
                assert!(client.is_closed() && !client.is_established());
                let mut out = client.take_output();
                let recs = read_all(&mut peer.rx, &mut out);
                assert_eq!(
                    (recs[0].content_type, recs[0].data.as_slice()),
                    (ContentType::Alert, &[2u8, 20][..])
                );
            }
            assert!(
                !matches!(client.poll_event(), Some(Event::ApplicationData(_))),
                "suite {suite:#06x} bit {bit}: nothing is delivered"
            );
        }
    }
}

#[test]
fn cbc_hmac_tamper_client_record_every_bit() {
    // The same for the records the client writes, checked by a receiver holding the independently derived keys:
    // every bit of the fragment of an application record gives the one bad_record_mac.
    for (suite, name, ..) in CBC {
        let (mut client, peer) = connect(suite, P256, true, 11);
        client.send_application_data(b"hello").unwrap();
        let clean = client.take_output();
        let rx_keys = keys(suite, &peer.server.client_mac, &peer.server.client_write);
        // A receiver at sequence number 1: it has read the Finished record (sequence 0).
        let fresh_rx = || {
            let mut rx = Tls12Receiver::new();
            rx.install(&rx_keys).unwrap();
            let (r, n) = rx.read(&peer.finished_record).unwrap();
            assert_eq!(
                (r.content_type, n),
                (ContentType::Handshake, peer.finished_record.len())
            );
            rx
        };
        let (r, n) = fresh_rx().read(&clean).unwrap();
        assert_eq!(
            (r.data.as_slice(), n),
            (&b"hello"[..], clean.len()),
            "{name}: untampered"
        );
        for bit in 5 * 8..clean.len() * 8 {
            let mut w = clean.clone();
            w[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                fresh_rx().read(&w).unwrap_err(),
                Error::Alert(Alert::BadRecordMac),
                "{name} bit {bit}"
            );
        }
    }
}

#[test]
fn cbc_hmac_encrypt_then_mac_is_never_accepted() {
    // The client does not offer encrypt_then_mac (RFC 7366 is not implemented), so a ServerHello that agrees to it
    // is an unsolicited extension: refused, never acted on.
    let suite = 0xc013;
    let mut client = Client::new(config(suite, true), random(2), TestAuth::default()).unwrap();
    let mut server = Server::new(suite, X25519);
    let mut tx = Tls12Sender::new();
    let mut rx = Tls12Receiver::new();
    let mut bytes = client.take_output();
    let ch = read_all(&mut rx, &mut bytes).remove(0).data;
    server.read_client_hello(&ch);
    let mut sh = server.default_sh();
    sh.exts.as_mut().unwrap().push((0x0016, vec![]));
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &encode_sh(&sh), &mut wire)
        .unwrap();
    assert!(client.handle_input(&wire).is_err());
    assert!(client.is_closed());
    let mut out = client.take_output();
    let recs = read_all(&mut rx, &mut out);
    assert_eq!(
        (recs[0].content_type, recs[0].data.as_slice()),
        (
            ContentType::Alert,
            &[2u8, Alert::UnsupportedExtension.to_u8()][..]
        )
    );
}
