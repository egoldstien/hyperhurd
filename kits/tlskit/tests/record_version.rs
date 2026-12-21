//! The record-header version policy (`RecordVersionPolicy`) and the other header rules the receivers enforce.
//!
//! Three layers of test. (1) The receivers alone, table-driven: for every one of the 65536 values of the version
//! field, in every connection state, the set of accepted values equals the set the policy names, exactly, and every
//! refusal is the alert the notes record. (2) The engines, with the crate's own peers and records rewritten on the
//! wire: a ServerHello or ClientHello record at each interesting version, a later record at the wrong version, plain
//! and protected application data before the handshake is done. (3) The `tls::Config` knob. The decisions, the
//! RFC lines and the mutation checks are in `docs/notes/record-version.md`.

#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::nonminimal_bool
)]
#![allow(dead_code)]

mod common;
mod facade_support;
mod tls12_support;

use common::sha256;
use facade_support::{Peer13, named};
use tls12_support::{ECDSA_P256_SHA256, ECDSA256_SECRET, TestAuth, X25519, chain, random};
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::ecdsa;
use tlskit::record::{
    ContentType, DiscardReason, DtlsReceiver, DtlsSender, Endpoint, RecordVersionPolicy,
    Tls12Protection, Tls12Receiver, Tls12Sender, Tls13Receiver, Tls13Sender, Tls13Suite,
    dtls_version_accepted, tls12_version_accepted, tls13_version_accepted,
};
use tlskit::tls12::{Client as Client12, Config as Config12, Event as Event12};
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls12_server::SignerKind;
use tlskit::tls12_server::{
    Credential, Server as Server12, ServerConfig as ServerConfig12, Signer,
};
use tlskit::tls13::{
    Client as Client13, ClientInputs, Config as Config13, Event as Event13, Server as Server13,
    ServerConfig as ServerConfig13, ServerInputs, Signer as Signer13,
};
use tlskit::{Alert, Error, p256};

use Alert::{DecodeError, ProtocolVersion, RecordOverflow, UnexpectedMessage};
use RecordVersionPolicy::{Lenient, Strict};

// ================================================================================================ helpers

const PV: Error = Error::Alert(ProtocolVersion);

fn range(lo: u16, hi: u16) -> Vec<u16> {
    (lo..=hi).collect()
}

/// A TLS record: type, version, length, fragment.
fn rec(ct: u8, version: u16, frag: &[u8]) -> Vec<u8> {
    let mut v = vec![ct, (version >> 8) as u8, version as u8];
    v.extend_from_slice(&(frag.len() as u16).to_be_bytes());
    v.extend_from_slice(frag);
    v
}

/// The `(start, end)` of every record in a stream of TLS records.
fn spans(mut stream: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    while !stream.is_empty() {
        let n = 5 + usize::from(u16::from_be_bytes([stream[3], stream[4]]));
        out.push((at, at + n));
        at += n;
        stream = &stream[n..];
    }
    out
}

fn record_count(stream: &[u8]) -> usize {
    spans(stream).len()
}

/// `stream` with the version field of record `idx` replaced.
fn patch(stream: &[u8], idx: usize, version: u16) -> Vec<u8> {
    let (s, _) = spans(stream)[idx];
    let mut v = stream.to_vec();
    v[s + 1] = (version >> 8) as u8;
    v[s + 2] = version as u8;
    v
}

/// `stream` with the version field of every record that `pick` says replaced.
fn patch_where(stream: &[u8], version: u16, pick: impl Fn(usize, u8) -> bool) -> Vec<u8> {
    let mut v = stream.to_vec();
    for (i, (s, _)) in spans(stream).into_iter().enumerate() {
        if pick(i, stream[s]) {
            v[s + 1] = (version >> 8) as u8;
            v[s + 2] = version as u8;
        }
    }
    v
}

/// The accepted values among all 65536, and every refusal that is not `refusal`.
fn sweep(refusal: impl Fn(u16) -> Error, f: impl Fn(u16) -> Result<(), Error>) -> Vec<u16> {
    sweep_over(0..=u16::MAX, refusal, f)
}

/// The versions worth trying against a protected record, where each try costs a key schedule and an AEAD: every
/// `{3,XX}`, and every major octet with the minor octets 0x00, 0x03, 0xFD and 0xFF (the plaintext sweeps above cover
/// all 65536 values; what is specific here is that the header is authenticated).
fn protected_versions() -> Vec<u16> {
    let mut v: Vec<u16> = range(0x0300, 0x03FF);
    for major in 0..=255u16 {
        for minor in [0x00u16, 0x03, 0xFD, 0xFF] {
            v.push(major << 8 | minor);
        }
    }
    v.sort_unstable();
    v.dedup();
    v
}

fn sweep_over(
    versions: impl IntoIterator<Item = u16>,
    refusal: impl Fn(u16) -> Error,
    f: impl Fn(u16) -> Result<(), Error>,
) -> Vec<u16> {
    let mut ok = Vec::new();
    for v in versions {
        match f(v) {
            Ok(()) => ok.push(v),
            Err(e) => assert_eq!(e, refusal(v), "version {v:#06x}"),
        }
    }
    ok
}

/// No application data event came up (an `AlertSent` is fine and expected).
fn assert_no_data<E: std::fmt::Debug>(mut next: impl FnMut() -> Option<E>) {
    while let Some(e) = next() {
        assert!(!format!("{e:?}").starts_with("ApplicationData"), "{e:?}");
    }
}

fn fatal(alert: Alert) -> Vec<u8> {
    vec![2, alert.to_u8()]
}

fn gcm_keys(seed: u8) -> tlskit::record::Tls12KeyBlock {
    let p = Tls12Protection::AesGcm128;
    let kb: Vec<u8> = (0..p.key_block_len()).map(|i| (i as u8) ^ seed).collect();
    p.split_key_block(&kb).unwrap()
}

// ================================================================================ (1a) TLS 1.2 receiver

#[test]
fn tls12_receiver_accepts_exactly_the_policy_set_in_every_state() {
    use Endpoint::{Client, Server};
    // (policy, endpoint, negotiated) -> the accepted set. Written out, not derived from the code under test.
    let cases: [(RecordVersionPolicy, Endpoint, bool, Vec<u16>); 8] = [
        // A client before the ServerHello: the server echoes or lowers the version (RFC 9846 E: SHOULD name the
        // negotiated version from the ServerHello on; the record carrying the ServerHello may still be lower).
        (Strict, Client, false, range(0x0301, 0x0303)),
        // A server before the ClientHello is processed: any {3,XX} (RFC 5246 E.1, MUST).
        (Strict, Server, false, range(0x0300, 0x03FF)),
        (Strict, Client, true, vec![0x0303]),
        (Strict, Server, true, vec![0x0303]),
        (Lenient, Client, false, range(0x0300, 0x03FF)),
        (Lenient, Server, false, range(0x0300, 0x03FF)),
        (Lenient, Client, true, range(0x0300, 0x03FF)),
        (Lenient, Server, true, range(0x0300, 0x03FF)),
    ];
    for (policy, endpoint, negotiated, want) in cases {
        let ok = sweep(
            |_| PV,
            |v| {
                let mut rx = Tls12Receiver::new();
                rx.set_version_policy(policy);
                rx.set_endpoint(endpoint);
                if negotiated {
                    rx.set_version_negotiated();
                }
                rx.read(&rec(22, v, &[1, 0, 0, 0])).map(|_| ())
            },
        );
        assert_eq!(ok, want, "{policy:?} {endpoint:?} negotiated={negotiated}");
        // The public predicate agrees with the receiver.
        let by_predicate: Vec<u16> = (0..=u16::MAX)
            .filter(|&v| tls12_version_accepted(policy, endpoint, negotiated, v))
            .collect();
        assert_eq!(by_predicate, want);
    }
}

#[test]
fn tls12_protected_records_are_bound_to_their_header_version() {
    // RFC 5246 6.2.3.3: the AEAD additional data holds the version, so a rewritten header cannot authenticate even
    // where a policy would let it through. Strict refuses by policy first (protocol_version); Lenient by the tag.
    let blk = gcm_keys(1);
    let mut tx = Tls12Sender::new();
    tx.install(&blk.client).unwrap();
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, b"hello", &mut wire)
        .unwrap();
    for policy in [Strict, Lenient] {
        let ok = sweep_over(
            protected_versions(),
            |v| match (policy, v >> 8) {
                (_, m) if m != 3 => PV,
                (Strict, _) => PV,
                (Lenient, _) => Error::Alert(Alert::BadRecordMac),
            },
            |v| {
                let blk = gcm_keys(1);
                let mut rx = Tls12Receiver::new();
                rx.set_version_policy(policy);
                rx.set_version_negotiated();
                rx.install(&blk.client).unwrap();
                let w = patch(&wire, 0, v);
                let (r, n) = rx.read(&w)?;
                assert_eq!((r.data.as_slice(), n), (&b"hello"[..], w.len()));
                Ok(())
            },
        );
        assert_eq!(ok, vec![0x0303], "{policy:?}");
    }
}

// ================================================================================ (1b) TLS 1.3 receiver

fn t13_plain(ct: u8) -> Vec<u8> {
    match ct {
        22 => vec![1, 0, 0, 0],
        21 => vec![2, 40],
        20 => vec![1],
        _ => unreachable!(),
    }
}

#[derive(Clone, Copy, Debug)]
struct T13State {
    policy: RecordVersionPolicy,
    endpoint: Endpoint,
    legacy: bool,
    /// Read one plaintext handshake record first (a client's first flight ends there).
    after_hello: bool,
    /// The server engine reported its ClientHello.
    negotiated: bool,
}

fn t13_rx(st: T13State) -> Tls13Receiver {
    let mut rx = Tls13Receiver::new();
    rx.set_version_policy(st.policy);
    rx.set_endpoint(st.endpoint);
    rx.set_legacy_peer_possible(st.legacy);
    rx.set_compat_ccs_allowed(true);
    if st.after_hello {
        let hello = rec(22, 0x0303, &[1, 0, 0, 0]);
        rx.read(&hello).unwrap();
    }
    if st.negotiated {
        rx.set_version_negotiated();
    }
    rx
}

#[test]
fn tls13_receiver_accepts_exactly_the_policy_set_in_every_state() {
    use Endpoint::{Client, Server};
    let all = range(0x0300, 0x03FF);
    let s = |endpoint, legacy, after_hello, negotiated| T13State {
        policy: Strict,
        endpoint,
        legacy,
        after_hello,
        negotiated,
    };
    // (state, content type, accepted set). RFC 9846 5.1: 0x0303 on everything but an initial ClientHello, which may
    // be 0x0301; 5.2: protected records 0x0303. The one widening is a pre-ServerHello alert of a client that also
    // offered TLS 1.2 (the server may be a TLS 1.2 one).
    let mut cases: Vec<(T13State, u8, Vec<u16>)> = Vec::new();
    for ct in [22u8, 21, 20] {
        cases.push((s(Client, false, false, false), ct, vec![0x0303]));
        cases.push((s(Client, true, true, false), ct, vec![0x0303]));
        cases.push((s(Server, false, false, false), ct, vec![0x0301, 0x0303]));
        cases.push((s(Server, false, false, true), ct, vec![0x0303]));
    }
    cases.push((s(Client, true, false, false), 22, vec![0x0303]));
    cases.push((s(Client, true, false, false), 20, vec![0x0303]));
    cases.push((s(Client, true, false, false), 21, range(0x0301, 0x0303)));
    for ct in [22u8, 21, 20] {
        for endpoint in [Client, Server] {
            for (legacy, after_hello, negotiated) in [
                (false, false, false),
                (true, false, false),
                (true, true, true),
            ] {
                cases.push((
                    T13State {
                        policy: Lenient,
                        endpoint,
                        legacy,
                        after_hello,
                        negotiated,
                    },
                    ct,
                    all.clone(),
                ));
            }
        }
    }
    for (st, ct, want) in cases {
        let ok = sweep(
            |_| PV,
            |v| {
                let mut rx = t13_rx(st);
                rx.read(&rec(ct, v, &t13_plain(ct))).map(|_| ())
            },
        );
        assert_eq!(ok, want, "{st:?} content type {ct}");
        let by_predicate: Vec<u16> = (0..=u16::MAX)
            .filter(|&v| {
                tls13_version_accepted(
                    st.policy,
                    st.endpoint,
                    !(st.after_hello || st.negotiated),
                    st.legacy,
                    ContentType::from_u8(ct).unwrap(),
                    v,
                )
            })
            .collect();
        assert_eq!(by_predicate, want, "predicate {st:?} content type {ct}");
    }
}

#[test]
fn tls13_protected_records_are_bound_to_their_header_version() {
    let suite = Tls13Suite::Aes128GcmSha256;
    let secret = [7u8; 32];
    let mut tx = Tls13Sender::new();
    tx.install(suite, &secret).unwrap();
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, b"hello", &mut wire)
        .unwrap();
    assert_eq!(
        &wire[..3],
        &[23, 3, 3],
        "RFC 9846 5.2: opaque_type 23, 0x0303"
    );
    for endpoint in [Endpoint::Client, Endpoint::Server] {
        for policy in [Strict, Lenient] {
            let ok = sweep_over(
                protected_versions(),
                |v| match (policy, v >> 8) {
                    (_, m) if m != 3 => PV,
                    (Strict, _) => PV,
                    (Lenient, _) => Error::Alert(Alert::BadRecordMac),
                },
                |v| {
                    let mut rx = Tls13Receiver::new();
                    rx.set_version_policy(policy);
                    rx.set_endpoint(endpoint);
                    rx.set_version_negotiated();
                    rx.install(suite, &secret).unwrap();
                    let w = patch(&wire, 0, v);
                    let (r, _) = rx.read(&w)?;
                    assert_eq!(r.unwrap().data, b"hello");
                    Ok(())
                },
            );
            assert_eq!(ok, vec![0x0303], "{endpoint:?} {policy:?}");
        }
    }
}

// ===================================================================================== (1c) DTLS receiver

fn dtls_plain(version: u16, epoch: u16, ct: u8, frag: &[u8]) -> Vec<u8> {
    let mut v = vec![ct, (version >> 8) as u8, version as u8];
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0, 0, 1]);
    v.extend_from_slice(&(frag.len() as u16).to_be_bytes());
    v.extend_from_slice(frag);
    v
}

#[test]
fn dtls_receiver_accepts_exactly_the_policy_set() {
    // Epoch 0 (plaintext): {254,255} (DTLS 1.0 framing: the HelloVerifyRequest and a DTLS 1.0 client's ClientHello,
    // RFC 6347 4.2.1) and {254,253}, until the engine says the hello was processed; then {254,253} only.
    for (policy, negotiated, want) in [
        (Strict, false, vec![0xFEFD, 0xFEFF]),
        (Strict, true, vec![0xFEFD]),
        (Lenient, false, range(0xFE00, 0xFEFF)),
        (Lenient, true, range(0xFE00, 0xFEFF)),
    ] {
        let mut ok = Vec::new();
        for v in 0..=u16::MAX {
            let mut rx = DtlsReceiver::new();
            rx.set_version_policy(policy);
            if negotiated {
                rx.set_version_negotiated();
            }
            let out = rx.open_datagram(&dtls_plain(v, 0, 22, &[1, 0, 0, 0]));
            if out.records.len() == 1 {
                assert!(out.discarded.is_empty());
                ok.push(v);
            } else {
                let why = if v >> 8 == 0xFE {
                    DiscardReason::BadVersion
                } else {
                    // The header parser refuses a major octet other than 254 before any policy is asked.
                    DiscardReason::Malformed
                };
                assert_eq!(out.discarded, [why], "{v:#06x}");
            }
        }
        assert_eq!(ok, want, "epoch 0 {policy:?} negotiated={negotiated}");
        let by_predicate: Vec<u16> = (0..=u16::MAX)
            .filter(|&v| dtls_version_accepted(policy, 0, negotiated, v))
            .collect();
        assert_eq!(by_predicate, want);
    }
    // Epoch 1 (protected): exactly {254,253} under Strict, whatever the engine said; the version is in the
    // authenticated header, so a rewritten one fails the tag even under Lenient.
    for policy in [Strict, Lenient] {
        let mut ok = Vec::new();
        for v in protected_versions() {
            let mut tx = DtlsSender::new();
            tx.advance_epoch(&gcm_keys(3).client).unwrap();
            let mut wire = Vec::new();
            tx.write(1, ContentType::ApplicationData, b"hi", &mut wire)
                .unwrap();
            wire[1] = (v >> 8) as u8;
            wire[2] = v as u8;
            let mut rx = DtlsReceiver::new();
            rx.set_version_policy(policy);
            rx.advance_epoch(&gcm_keys(3).client).unwrap();
            let out = rx.open_datagram(&wire);
            if out.records.len() == 1 {
                ok.push(v);
            } else {
                let why = match (policy, v >> 8) {
                    (_, m) if m != 0xFE => DiscardReason::Malformed,
                    (Strict, _) => DiscardReason::BadVersion,
                    (Lenient, _) => DiscardReason::AuthenticationFailed,
                };
                assert_eq!(out.discarded, [why], "{policy:?} {v:#06x}");
            }
        }
        assert_eq!(ok, vec![0xFEFD], "epoch 1 {policy:?}");
        let by_predicate: Vec<u16> = (0..=u16::MAX)
            .filter(|&v| dtls_version_accepted(policy, 1, false, v))
            .collect();
        assert_eq!(
            by_predicate,
            if policy == Strict {
                vec![0xFEFD]
            } else {
                range(0xFE00, 0xFEFF)
            }
        );
    }
}

// ======================================================================= (1d) the other header rules

#[test]
fn header_sanity_rules_hold_under_both_policies() {
    for policy in [Strict, Lenient] {
        // Major version 3 only; every other major is protocol_version (the existing choice), for every minor.
        for major in [0u8, 1, 2, 4, 0xFE, 0xFF] {
            let mut rx = Tls12Receiver::new();
            rx.set_version_policy(policy);
            assert_eq!(rx.read(&[22, major, 3, 0, 1, 0]), Err(PV));
            let mut rx = Tls13Receiver::new();
            rx.set_version_policy(policy);
            assert_eq!(rx.read(&[22, major, 3, 0, 1, 0]), Err(PV));
        }
        // An undefined content type is unexpected_message.
        for ct in [0u8, 19, 24, 25, 255] {
            let mut rx = Tls12Receiver::new();
            rx.set_version_policy(policy);
            assert_eq!(
                rx.read(&rec(ct, 0x0303, &[0])),
                Err(Error::Alert(UnexpectedMessage))
            );
            let mut rx = Tls13Receiver::new();
            rx.set_version_policy(policy);
            assert_eq!(
                rx.read(&rec(ct, 0x0303, &[0])),
                Err(Error::Alert(UnexpectedMessage))
            );
        }
        // Length caps: judged on the header alone (a record that is too long is refused before its body arrives).
        let cap = |ct: u8, len: usize| [ct, 3, 3, (len >> 8) as u8, len as u8];
        let protected12 = |len: usize| {
            let mut rx = Tls12Receiver::new();
            rx.set_version_policy(policy);
            rx.set_version_negotiated();
            rx.install(&gcm_keys(1).client).unwrap();
            rx.read(&cap(23, len))
        };
        let protected13 = |len: usize| {
            let mut rx = Tls13Receiver::new();
            rx.set_version_policy(policy);
            rx.install(Tls13Suite::Aes128GcmSha256, &[1; 32]).unwrap();
            rx.read(&cap(23, len))
        };
        let overflow = || Err::<(), _>(Error::Alert(RecordOverflow));
        let mut rx = Tls12Receiver::new();
        rx.set_version_policy(policy);
        assert_eq!(rx.read(&cap(22, 1 << 14)), Err(Error::Truncated));
        let mut rx = Tls12Receiver::new();
        assert_eq!(rx.read(&cap(22, (1 << 14) + 1)).map(|_| ()), overflow());
        assert_eq!(protected12((1 << 14) + 2048), Err(Error::Truncated));
        assert_eq!(protected12((1 << 14) + 2049).map(|_| ()), overflow());
        let mut rx = Tls13Receiver::new();
        rx.set_version_policy(policy);
        assert_eq!(rx.read(&cap(22, 1 << 14)), Err(Error::Truncated));
        let mut rx = Tls13Receiver::new();
        assert_eq!(rx.read(&cap(22, (1 << 14) + 1)).map(|_| ()), overflow());
        assert_eq!(protected13((1 << 14) + 256), Err(Error::Truncated));
        assert_eq!(protected13((1 << 14) + 257).map(|_| ()), overflow());
        // Zero-length handshake, alert and change_cipher_spec fragments (RFC 5246 6.2.1; RFC 9846 5.1) are refused
        // in TLS 1.2; zero-length handshake and alert in TLS 1.3 (its change_cipher_spec rule is separate).
        for ct in [20u8, 21, 22] {
            let mut rx = Tls12Receiver::new();
            rx.set_version_policy(policy);
            assert_eq!(
                rx.read(&rec(ct, 0x0303, &[])),
                Err(Error::Alert(UnexpectedMessage))
            );
        }
        for ct in [21u8, 22] {
            let mut rx = Tls13Receiver::new();
            rx.set_version_policy(policy);
            assert_eq!(
                rx.read(&rec(ct, 0x0303, &[])),
                Err(Error::Alert(UnexpectedMessage))
            );
        }
        // A zero-length application data record is allowed when it is protected (and only then).
        let blk = gcm_keys(1);
        let mut tx = Tls12Sender::new();
        tx.install(&blk.client).unwrap();
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, b"", &mut wire)
            .unwrap();
        let mut rx = Tls12Receiver::new();
        rx.set_version_policy(policy);
        rx.set_version_negotiated();
        rx.install(&gcm_keys(1).client).unwrap();
        assert!(rx.read(&wire).unwrap().0.data.is_empty());
        // Plaintext application data is refused at once, before keys, in both versions.
        let mut rx = Tls12Receiver::new();
        rx.set_version_policy(policy);
        assert_eq!(
            rx.read(&rec(23, 0x0303, b"x")),
            Err(Error::Alert(UnexpectedMessage))
        );
        let mut rx = Tls13Receiver::new();
        rx.set_version_policy(policy);
        assert_eq!(
            rx.read(&rec(23, 0x0303, b"x")),
            Err(Error::Alert(UnexpectedMessage))
        );
        // TLS 1.3: an alert record holds exactly one two-octet alert (RFC 9846 5.1; decode_error, section 6).
        for n in [1usize, 3, 4] {
            let mut rx = Tls13Receiver::new();
            rx.set_version_policy(policy);
            assert_eq!(
                rx.read(&rec(21, 0x0303, &vec![2u8; n])),
                Err(Error::Alert(DecodeError)),
                "plaintext alert of {n} octets"
            );
        }
        let mut rx = Tls13Receiver::new();
        rx.set_version_policy(policy);
        assert!(rx.read(&rec(21, 0x0303, &[2, 40])).is_ok());
        // The same inside a protected record.
        let suite = Tls13Suite::Aes128GcmSha256;
        for n in [1usize, 3] {
            let mut tx = Tls13Sender::new();
            tx.install(suite, &[9; 32]).unwrap();
            let mut wire = Vec::new();
            tx.write(ContentType::Alert, &vec![1u8; n], &mut wire)
                .unwrap();
            let mut rx = Tls13Receiver::new();
            rx.set_version_policy(policy);
            rx.install(suite, &[9; 32]).unwrap();
            assert_eq!(
                rx.read(&wire),
                Err(Error::Alert(DecodeError)),
                "protected alert of {n}"
            );
        }
        // DTLS: plaintext application data and zero-length handshake fragments are discarded.
        let mut rx = DtlsReceiver::new();
        rx.set_version_policy(policy);
        let out = rx.open_datagram(&dtls_plain(0xFEFD, 0, 23, b"x"));
        assert_eq!(out.discarded, [DiscardReason::Malformed]);
        let out = rx.open_datagram(&dtls_plain(0xFEFD, 0, 22, b""));
        assert_eq!(out.discarded, [DiscardReason::Malformed]);
    }
}

#[test]
fn policy_defaults_and_accessors() {
    assert_eq!(RecordVersionPolicy::default(), Strict);
    assert_eq!(Tls12Receiver::new().version_policy(), Strict);
    assert_eq!(Tls13Receiver::new().version_policy(), Strict);
    assert_eq!(DtlsReceiver::new().version_policy(), Strict);
    let mut rx = Tls12Receiver::new();
    rx.set_version_policy(Lenient);
    assert_eq!(rx.version_policy(), Lenient);
    // The default endpoint of a receiver is the client's (it reads a server): a ClientHello at 0x0301 is not its
    // business, a ServerHello at 0x0301 is.
    assert!(
        Tls13Receiver::new()
            .read(&rec(22, 0x0301, &[1, 0, 0, 0]))
            .is_err()
    );
    assert!(
        Tls12Receiver::new()
            .read(&rec(22, 0x0301, &[2, 0, 0, 0]))
            .is_ok()
    );
}

// =============================================================================== (2) the engines: TLS 1.2

fn t12_client(policy: RecordVersionPolicy) -> Client12<TestAuth> {
    let cfg = Config12 {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite(0xc02b)],
        groups: vec![NamedGroup(X25519)],
        ..Config12::default()
    };
    let mut c = Client12::new(cfg, random(3), TestAuth::default()).unwrap();
    c.set_record_version_policy(policy);
    c
}

struct HmacT;

impl ecdsa::Hmac for HmacT {
    fn output_len(&self) -> usize {
        32
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        use tlskit::hmac::Hmac;
        use tlskit::sha2::Sha256;
        let mut m = Hmac::<Sha256>::new(key);
        parts.iter().for_each(|p| m.update(p));
        m.finalize().as_bytes().to_vec()
    }
}

struct P256Signer {
    schemes: Vec<SignatureScheme>,
}

impl Signer for P256Signer {
    fn kind(&self) -> SignerKind {
        SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, _scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        let sk = p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap();
        let raw = ecdsa::p256::sign_deterministic(&sk, &sha256(content), &HmacT)?;
        Ok(ecdsa::p256::encode_der(&raw)?)
    }
}

fn t12_server(policy: RecordVersionPolicy) -> Server12 {
    let signer = P256Signer {
        schemes: vec![SignatureScheme(ECDSA_P256_SHA256)],
    };
    let cfg = ServerConfig12::new(vec![Credential::ecdhe(chain(), Box::new(signer))]);
    let mut s = Server12::new(cfg, random(9)).unwrap();
    s.set_record_version_policy(policy);
    s
}

/// The client's records after it queued the ClientHello, and the server's answer to it.
fn t12_hello_exchange() -> (Vec<u8>, Vec<u8>) {
    let mut c = t12_client(Strict);
    let mut s = t12_server(Strict);
    let ch = c.take_output();
    s.handle_input(&ch).unwrap();
    (ch, s.take_output())
}

#[test]
fn tls12_client_judges_the_serverhello_record_version() {
    let (_, flight) = t12_hello_exchange();
    assert!(record_count(&flight) >= 1);
    let versions = [
        0x0200u16, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x0400, 0x0000, 0xFEFD, 0xFFFF,
    ];
    for policy in [Strict, Lenient] {
        for v in versions {
            let mut c = t12_client(policy);
            let mut s = t12_server(Strict);
            s.handle_input(&c.take_output()).unwrap();
            let flight = s.take_output();
            let r = c.handle_input(&patch(&flight, 0, v));
            let accepted = match policy {
                Strict => (0x0301..=0x0303).contains(&v),
                Lenient => (0x0300..=0x03FF).contains(&v),
            };
            if accepted {
                r.unwrap_or_else(|e| panic!("{policy:?} {v:#06x}: {e:?}"));
                assert!(!c.take_output().is_empty(), "the client answers");
            } else {
                assert_eq!(r, Err(PV), "{policy:?} {v:#06x}");
                let out = c.take_output();
                assert!(
                    out.ends_with(&fatal(ProtocolVersion)),
                    "{policy:?} {v:#06x}: {out:?}"
                );
            }
        }
    }
}

#[test]
fn tls12_client_wants_exactly_0x0303_after_the_serverhello() {
    // Every record of the server's flight after the one that carried the ServerHello, then the final flight.
    let (_, flight) = t12_hello_exchange();
    let n = record_count(&flight);
    for policy in [Strict, Lenient] {
        for later in 1..n {
            let mut c = t12_client(policy);
            let mut s = t12_server(Strict);
            s.handle_input(&c.take_output()).unwrap();
            let flight = s.take_output();
            let r = c.handle_input(&patch(&flight, later, 0x0301));
            match policy {
                Strict => assert_eq!(r, Err(PV), "record {later}"),
                Lenient => assert_eq!(r, Ok(()), "record {later}"),
            }
        }
    }
    // The ServerHello at 0x0301 (a server echoing the client's old version) does not license the rest.
    let mut c = t12_client(Strict);
    let mut s = t12_server(Strict);
    s.handle_input(&c.take_output()).unwrap();
    let flight = s.take_output();
    if n > 1 {
        let all_old = patch_where(&flight, 0x0301, |_, _| true);
        assert_eq!(c.handle_input(&all_old), Err(PV));
    }
    // The final flight (ChangeCipherSpec, protected Finished): 0x0303 or nothing under Strict.
    for (idx, ct_name) in [(0usize, "ChangeCipherSpec"), (1, "Finished")] {
        for policy in [Strict, Lenient] {
            for v in [0x0301u16, 0x0302, 0x0304] {
                let mut c = t12_client(policy);
                let mut s = t12_server(Strict);
                s.handle_input(&c.take_output()).unwrap();
                c.handle_input(&s.take_output()).unwrap();
                s.handle_input(&c.take_output()).unwrap();
                let fin = s.take_output();
                assert_eq!(record_count(&fin), 2, "CCS and Finished");
                let r = c.handle_input(&patch(&fin, idx, v));
                match (policy, idx) {
                    (Strict, _) => assert_eq!(r, Err(PV), "{ct_name} {v:#06x}"),
                    // The CCS has no tag: Lenient lets it by.
                    (Lenient, 0) => assert_eq!(r, Ok(()), "{ct_name} {v:#06x}"),
                    // The Finished is bound to its header version by the AEAD tag.
                    (Lenient, _) => {
                        assert_eq!(
                            r,
                            Err(Error::Alert(Alert::BadRecordMac)),
                            "{ct_name} {v:#06x}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn tls12_server_accepts_any_03xx_for_the_clienthello_and_0x0303_after() {
    for policy in [Strict, Lenient] {
        for v in [
            0x0200u16, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x03FF, 0x0400, 0x0000, 0xFEFD,
        ] {
            let mut c = t12_client(Strict);
            let mut s = t12_server(policy);
            let r = s.handle_input(&patch(&c.take_output(), 0, v));
            if (0x0300..=0x03FF).contains(&v) {
                // RFC 5246 E.1: MUST accept any {03,XX} for the ClientHello, under both policies.
                assert_eq!(r, Ok(()), "{policy:?} {v:#06x}");
            } else {
                assert_eq!(r, Err(PV), "{policy:?} {v:#06x}");
                assert!(s.take_output().ends_with(&fatal(ProtocolVersion)));
            }
        }
        // A later record (the client's second flight): exactly 0x0303 under Strict.
        let mut c = t12_client(Strict);
        let mut s = t12_server(Strict);
        s.handle_input(&c.take_output()).unwrap();
        c.handle_input(&s.take_output()).unwrap();
        let second = c.take_output();
        let n = record_count(&second);
        assert_eq!(n, 3, "ClientKeyExchange, ChangeCipherSpec, Finished");
        for idx in 0..n {
            let mut s = t12_server(policy);
            let mut c2 = t12_client(Strict);
            s.handle_input(&c2.take_output()).unwrap();
            c2.handle_input(&s.take_output()).unwrap();
            let second = c2.take_output();
            let r = s.handle_input(&patch(&second, idx, 0x0301));
            match (policy, idx) {
                (Strict, _) => assert_eq!(r, Err(PV), "{idx}"),
                (Lenient, 2) => assert_eq!(r, Err(Error::Alert(Alert::BadRecordMac)), "{idx}"),
                (Lenient, _) => assert_eq!(r, Ok(()), "{idx}"),
            }
        }
    }
}

#[test]
fn tls12_lenient_completes_a_handshake_with_odd_plaintext_versions() {
    // Old behaviour kept: any minor version on the plaintext records of both sides, the handshake still completes.
    let mut c = t12_client(Lenient);
    let mut s = t12_server(Lenient);
    // Only the records that are not under protection: the first record of a flight and the ChangeCipherSpec.
    let odd = |stream: &[u8]| patch_where(stream, 0x0301, |i, ct| i == 0 || ct == 20);
    s.handle_input(&odd(&c.take_output())).unwrap();
    c.handle_input(&odd(&s.take_output())).unwrap();
    s.handle_input(&odd(&c.take_output())).unwrap();
    c.handle_input(&odd(&s.take_output())).unwrap();
    assert_eq!(c.poll_event(), Some(Event12::HandshakeComplete));
}

#[test]
fn tls12_engines_refuse_application_data_before_the_handshake_is_done() {
    let data = rec(23, 0x0303, b"inject");
    let unexpected = Err(Error::Alert(UnexpectedMessage));
    for policy in [Strict, Lenient] {
        // Client, at start and after the server's flight (plaintext state both times).
        let mut c = t12_client(policy);
        assert_eq!(c.handle_input(&data), unexpected);
        assert!(c.take_output().ends_with(&fatal(UnexpectedMessage)));
        assert!(c.handle_input(&[]).is_err(), "sticky");
        let mut c = t12_client(policy);
        let mut s = t12_server(policy);
        s.handle_input(&c.take_output()).unwrap();
        c.handle_input(&s.take_output()).unwrap();
        c.take_output();
        assert_eq!(c.handle_input(&data), unexpected);
        assert_no_data(|| c.poll_event());
        // Server, at start and after its first flight.
        let mut s = t12_server(policy);
        assert_eq!(s.handle_input(&data), unexpected);
        assert!(s.take_output().ends_with(&fatal(UnexpectedMessage)));
        let mut c = t12_client(policy);
        let mut s = t12_server(policy);
        s.handle_input(&c.take_output()).unwrap();
        s.take_output();
        assert_eq!(s.handle_input(&data), unexpected);
        assert_no_data(|| s.poll_event());
    }
}

// =============================================================================== (2) the engines: TLS 1.3

#[derive(Default)]
struct Verify13;

impl Authenticator for Verify13 {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let k = p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap();
        if a.scheme == SignatureScheme::ECDSA_SECP256R1_SHA256
            && ecdsa::p256::verify_der(&k.public_key(), &sha256(a.signed_content), a.signature)
                .is_ok()
        {
            Verdict::Accept
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

struct Sign13;

impl Signer13 for Sign13 {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        let k = p256::SecretKey::from_random_octets(&[0x42; 32])?;
        let sig = ecdsa::p256::sign_deterministic(&k, &sha256(content), &HmacT)?;
        Ok(ecdsa::p256::encode_der(&sig)?)
    }
}

fn t13_client(policy: RecordVersionPolicy, compat: bool, group: u16) -> Client13<Verify13> {
    let cfg = Config13 {
        server_name: Some("example.test".into()),
        cipher_suites: vec![tlskit::tls13::CipherSuite(0x1301)],
        key_share_groups: vec![tlskit::tls13::NamedGroup(group)],
        compatibility_mode: compat,
        ..Config13::default()
    };
    let sid = if compat { vec![0x9c; 32] } else { Vec::new() };
    let inputs = ClientInputs {
        random: [0x31; 32],
        legacy_session_id: sid,
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    };
    let mut c = Client13::new(cfg, inputs, Verify13).unwrap();
    c.set_record_version_policy(policy);
    c
}

fn t13_server(policy: RecordVersionPolicy, group: u16) -> Server13<Sign13> {
    let cfg = ServerConfig13 {
        cipher_suites: vec![tlskit::tls13::CipherSuite(0x1301)],
        groups: vec![tlskit::tls13::NamedGroup(group)],
        certificate_chain: common::tls13_peer::fake_chain(),
        ..ServerConfig13::default()
    };
    let inputs = ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    let mut s = Server13::new(cfg, inputs, Sign13).unwrap();
    s.set_record_version_policy(policy);
    s
}

const X: u16 = 0x001d;
const P: u16 = 0x0017;

#[test]
fn tls13_client_wants_0x0303_on_the_serverhello_and_everything_after() {
    for policy in [Strict, Lenient] {
        for v in [
            0x0200u16, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x0400, 0x0000, 0xFEFD,
        ] {
            let mut c = t13_client(policy, true, X);
            let mut s = t13_server(Strict, X);
            s.handle_input(&c.take_output()).unwrap();
            let flight = s.take_output();
            assert!(record_count(&flight) >= 3, "ServerHello, CCS, protected");
            // The ServerHello record (index 0).
            let r = c.handle_input(&patch(&flight, 0, v));
            let ok = match policy {
                Strict => v == 0x0303,
                Lenient => (0x0300..=0x03FF).contains(&v),
            };
            if ok {
                r.unwrap_or_else(|e| panic!("{policy:?} {v:#06x}: {e:?}"));
            } else {
                assert_eq!(r, Err(PV), "ServerHello {policy:?} {v:#06x}");
                assert!(c.take_output().ends_with(&fatal(ProtocolVersion)));
            }
            // The compatibility ChangeCipherSpec (index 1), which RFC 9846 5.1 also pins to 0x0303.
            let mut c = t13_client(policy, true, X);
            let mut s = t13_server(Strict, X);
            s.handle_input(&c.take_output()).unwrap();
            let flight = s.take_output();
            let r = c.handle_input(&patch(&flight, 1, v));
            if ok {
                r.unwrap_or_else(|e| panic!("CCS {policy:?} {v:#06x}: {e:?}"));
            } else {
                assert_eq!(r, Err(PV), "CCS {policy:?} {v:#06x}");
            }
        }
    }
    // A protected record at a wrong version: Strict by policy, Lenient by the AEAD tag.
    for (policy, want) in [(Strict, PV), (Lenient, Error::Alert(Alert::BadRecordMac))] {
        let mut c = t13_client(policy, true, X);
        let mut s = t13_server(Strict, X);
        s.handle_input(&c.take_output()).unwrap();
        let flight = s.take_output();
        let last = record_count(&flight) - 1;
        assert_eq!(c.handle_input(&patch(&flight, last, 0x0301)), Err(want));
    }
    // The handshake completes with everything at 0x0303 and the application data flows (Strict default).
    let mut c = t13_client(Strict, true, X);
    let mut s = t13_server(Strict, X);
    s.handle_input(&c.take_output()).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert_eq!(c.poll_event(), Some(Event13::HandshakeComplete));
}

#[test]
fn tls13_client_hello_retry_request_record_is_0x0303_too() {
    // The HelloRetryRequest is a ServerHello record: 0x0303 under Strict (RFC 9846 5.1: ServerHello MUST).
    for v in [0x0301u16, 0x0303] {
        let mut c = t13_client(Strict, false, X);
        let mut s = t13_server(Strict, P);
        s.handle_input(&c.take_output()).unwrap();
        let hrr = s.take_output();
        let r = c.handle_input(&patch(&hrr, 0, v));
        if v == 0x0303 {
            assert_eq!(r, Ok(()));
            // The second ClientHello carries 0x0303 (the client engine sets it), and the server accepts it.
            let second = c.take_output();
            assert_eq!(&second[1..3], &[3, 3]);
            s.handle_input(&second).unwrap();
        } else {
            assert_eq!(r, Err(PV));
        }
    }
}

#[test]
fn tls13_server_judges_the_clienthello_and_every_later_record() {
    for policy in [Strict, Lenient] {
        for v in [
            0x0200u16, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x0400, 0x0000, 0xFEFD,
        ] {
            let mut c = t13_client(Strict, false, X);
            let mut s = t13_server(policy, X);
            let r = s.handle_input(&patch(&c.take_output(), 0, v));
            let ok = match policy {
                Strict => v == 0x0301 || v == 0x0303,
                Lenient => (0x0300..=0x03FF).contains(&v),
            };
            if ok {
                r.unwrap_or_else(|e| panic!("{policy:?} {v:#06x}: {e:?}"));
            } else {
                assert_eq!(r, Err(PV), "{policy:?} {v:#06x}");
                assert!(s.take_output().ends_with(&fatal(ProtocolVersion)));
            }
        }
        // The second ClientHello after a HelloRetryRequest (the client's share is X, the server wants P).
        for v in [0x0301u16, 0x0303] {
            let mut c = t13_client(Strict, false, X);
            let mut s = t13_server(policy, P);
            s.handle_input(&c.take_output()).unwrap();
            c.handle_input(&s.take_output()).unwrap();
            let second = c.take_output();
            let r = s.handle_input(&patch(&second, 0, v));
            match (policy, v) {
                (Strict, 0x0301) => assert_eq!(r, Err(PV), "second ClientHello at 0x0301"),
                _ => assert_eq!(r, Ok(()), "{policy:?} {v:#06x}"),
            }
        }
        // The client's final flight, record by record (compat CCS, protected Finished) at a wrong version.
        for idx in 0..2 {
            let mut c = t13_client(Strict, true, X);
            let mut s = t13_server(policy, X);
            s.handle_input(&c.take_output()).unwrap();
            c.handle_input(&s.take_output()).unwrap();
            let fin = c.take_output();
            assert_eq!(record_count(&fin), 2, "CCS and Finished");
            let r = s.handle_input(&patch(&fin, idx, 0x0301));
            match (policy, idx) {
                (Strict, _) => assert_eq!(r, Err(PV), "record {idx}"),
                (Lenient, 0) => assert_eq!(r, Ok(()), "record {idx}"),
                (Lenient, _) => {
                    assert_eq!(r, Err(Error::Alert(Alert::BadRecordMac)), "record {idx}");
                }
            }
        }
    }
}

#[test]
fn tls13_engines_refuse_application_data_before_the_handshake_is_done() {
    let plain = rec(23, 0x0303, b"inject");
    let unexpected = Err(Error::Alert(UnexpectedMessage));
    // Plaintext, both engines, at start.
    let mut c = t13_client(Strict, false, X);
    assert_eq!(c.handle_input(&plain), unexpected);
    let mut s = t13_server(Strict, X);
    assert_eq!(s.handle_input(&plain), unexpected);
    // Protected under the handshake keys, before the Finished: the client after the ServerHello record only.
    let mut c = t13_client(Strict, false, X);
    let mut s = t13_server(Strict, X);
    s.handle_input(&c.take_output()).unwrap();
    let flight = s.take_output();
    let (_, sh_end) = spans(&flight)[0];
    c.handle_input(&flight[..sh_end]).unwrap();
    let secret = c
        .handshake()
        .secrets()
        .server_handshake_traffic_secret()
        .unwrap()
        .to_vec();
    let mut tx = Tls13Sender::new();
    tx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    let mut data = Vec::new();
    tx.write(ContentType::ApplicationData, b"inject", &mut data)
        .unwrap();
    assert_eq!(c.handle_input(&data), unexpected);
    assert_no_data(|| c.poll_event());
    // The server after the ClientHello, under the client's handshake key, before the client's Finished.
    let mut c = t13_client(Strict, false, X);
    let mut s = t13_server(Strict, X);
    s.handle_input(&c.take_output()).unwrap();
    s.take_output();
    let secret = s
        .handshake()
        .secrets()
        .client_handshake_traffic_secret()
        .unwrap()
        .to_vec();
    let mut tx = Tls13Sender::new();
    tx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    let mut data = Vec::new();
    tx.write(ContentType::ApplicationData, b"inject", &mut data)
        .unwrap();
    assert_eq!(s.handle_input(&data), unexpected);
    assert_no_data(|| s.poll_event());
}

// ====================================================================================== (3) tls::Config

#[test]
fn the_facade_config_carries_the_policy_to_both_engines() {
    assert_eq!(tlskit::tls::Config::builder().record_version_policy, Strict);
    let build = |policy| {
        let mut b = named("example.test");
        b.record_version_policy = policy;
        b.build().unwrap()
    };
    assert_eq!(build(Lenient).record_version_policy(), Lenient);
    // TLS 1.2 server through the facade client: the ServerHello record at 0x0302 is fine, at 0x0200 or 0x0304 not,
    // a later record at 0x0301 not under Strict and fine (as far as the version goes) under Lenient.
    for (policy, v, ok) in [
        (Strict, 0x0302u16, true),
        (Strict, 0x0300, false),
        (Strict, 0x0304, false),
        (Strict, 0x0200, false),
        (Lenient, 0x0300, true),
        (Lenient, 0x0304, true),
        (Lenient, 0x0200, false),
    ] {
        let mut c = facade_support::client(build(policy), 5);
        let mut p = facade_support::Peer12::new(facade_support::server12());
        let flight = p.hello_flight(&c.take_output());
        let r = c.handle_input(&patch(&flight, 0, v));
        assert_eq!(r.is_ok(), ok, "tls12 {policy:?} {v:#06x}: {r:?}");
        if !ok {
            assert_eq!(r, Err(PV));
        }
    }
    // TLS 1.3 server through the facade client: ServerHello at 0x0301.
    for (policy, ok) in [(Strict, false), (Lenient, true)] {
        let mut c = facade_support::client(build(policy), 5);
        let mut p = Peer13::new(&c.take_output(), 0x1301, 0x001d);
        let flight = p.flight(&[]);
        let r = c.handle_input(&patch(&flight, 0, 0x0301));
        assert_eq!(r.is_ok(), ok, "tls13 {policy:?}: {r:?}");
        if !ok {
            assert_eq!(r, Err(PV));
        }
    }
    // A TLS 1.2 server's early plaintext alert at 0x0301 reaches the combined client as the alert, not as a
    // protocol_version of the client's own making.
    let mut c = facade_support::client(build(Strict), 5);
    c.take_output();
    let r = c.handle_input(&rec(21, 0x0301, &[2, 40]));
    assert_eq!(r, Err(Error::Alert(Alert::HandshakeFailure)));
}
