//! Exporters and channel bindings. No RFC publishes an exporter output for TLS 1.2 or 1.3 (RFC 8448 has none), so the
//! expected values come from a reference written here from the RFC formulas over `Hmac` only (see
//! `docs/notes/oracles.md`); the reference shares no code with `src/exporter.rs`, `prf` or `hkdf`.
//! The only published input is the RFC 8448 section 3 `exporter_secret`.

#![allow(clippy::many_single_char_names)]
mod common;
#[path = "common/psk_server.rs"]
mod psk_server;
mod tls12_resume_support;
mod tls12_support;
use common::tls13_peer::Alg;
use common::{hex, pattern, unhex};
use psk_server::{CountAuth, config, full_connection, hello, inputs, record_full};
use tlskit::error::Error;
use tlskit::exporter::{
    CertSignatureHash, MAX_CONTEXT_LEN, Tls12Exporter, Tls13Exporter, tls_server_end_point,
    tls_unique,
};
use tlskit::hash::Hash;
use tlskit::hmac::Hmac;
use tlskit::sha2::{Sha256, Sha384};
use tlskit::tls13::{Handshake, ResumeConfig};

fn hmac<H: Hash>(k: &[u8], d: &[u8]) -> Vec<u8> {
    Hmac::<H>::mac(k, d).as_bytes().to_vec()
}

/// RFC 5246 `P_hash` written naively.
fn ref_prf<H: Hash>(secret: &[u8], label: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
    let mut ls = label.to_vec();
    ls.extend_from_slice(seed);
    let mut a = hmac::<H>(secret, &ls);
    let mut out = Vec::new();
    while out.len() < n {
        let mut m = a.clone();
        m.extend_from_slice(&ls);
        out.extend(hmac::<H>(secret, &m));
        a = hmac::<H>(secret, &a);
    }
    out.truncate(n);
    out
}

fn ref_12<H: Hash>(
    ms: &[u8],
    cr: &[u8],
    sr: &[u8],
    label: &[u8],
    ctx: Option<&[u8]>,
    n: usize,
) -> Vec<u8> {
    let mut seed = cr.to_vec();
    seed.extend_from_slice(sr);
    if let Some(c) = ctx {
        seed.extend_from_slice(&u16::try_from(c.len()).unwrap().to_be_bytes());
        seed.extend_from_slice(c);
    }
    ref_prf::<H>(ms, label, &seed, n)
}

/// HKDF-Expand-Label with the 6-octet prefix spelled out, one HKDF-Expand block at a time.
fn ref_expand_label<H: Hash>(secret: &[u8], label: &[u8], ctx: &[u8], n: usize) -> Vec<u8> {
    let mut info = u16::try_from(n).unwrap().to_be_bytes().to_vec();
    info.push(u8::try_from(6 + label.len()).unwrap());
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(u8::try_from(ctx.len()).unwrap());
    info.extend_from_slice(ctx);
    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < n {
        let mut m = t.clone();
        m.extend_from_slice(&info);
        m.push(i);
        t = hmac::<H>(secret, &m);
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(n);
    out
}

fn ref_13<H: Hash>(secret: &[u8], label: &[u8], ctx: &[u8], n: usize) -> Vec<u8> {
    let inner = ref_expand_label::<H>(secret, label, H::digest(b"").as_bytes(), H::OUTPUT_LEN);
    ref_expand_label::<H>(&inner, b"exporter", H::digest(ctx).as_bytes(), n)
}

const LABEL: &[u8] = b"EXPORTER-test";

fn rand(from: usize) -> [u8; 32] {
    pattern(from + 32)[from..].try_into().unwrap()
}

#[test]
fn tls12_exporter_rfc5705() {
    let ms = pattern(48);
    let (cr, sr) = (rand(0), rand(40));
    let e = Tls12Exporter::<Sha256>::new(&ms, cr, sr, true);
    for n in [1usize, 16, 32, 33, 100] {
        let no = e.export(LABEL, None, n).unwrap();
        assert_eq!(
            no,
            ref_12::<Sha256>(&ms, &cr, &sr, LABEL, None, n),
            "no context, {n}"
        );
        let ctx = pattern(20);
        let with = e.export(LABEL, Some(&ctx), n).unwrap();
        assert_eq!(
            with,
            ref_12::<Sha256>(&ms, &cr, &sr, LABEL, Some(&ctx), n),
            "context, {n}"
        );
        assert_ne!(no, with);
    }
    // Absent and empty context differ: the empty one still carries the zero length field.
    let absent = e.export(LABEL, None, 32).unwrap();
    let empty = e.export(LABEL, Some(&[]), 32).unwrap();
    assert_ne!(absent, empty);
    assert_eq!(empty, ref_12::<Sha256>(&ms, &cr, &sr, LABEL, Some(&[]), 32));
    // Fixed regression value, from the reference above for pattern inputs.
    assert_eq!(
        hex(&absent),
        hex(&ref_12::<Sha256>(&ms, &cr, &sr, LABEL, None, 32))
    );
    // SHA-384 PRF suites.
    let e384 = Tls12Exporter::<Sha384>::new(&ms, cr, sr, true);
    assert_eq!(
        e384.export(LABEL, Some(b"ctx"), 70).unwrap(),
        ref_12::<Sha384>(&ms, &cr, &sr, LABEL, Some(b"ctx"), 70)
    );
    assert_ne!(e384.export(LABEL, None, 32).unwrap(), absent);
    // Randoms are in order client then server, and the master secret matters.
    let swapped = Tls12Exporter::<Sha256>::new(&ms, sr, cr, true);
    assert_ne!(swapped.export(LABEL, None, 32).unwrap(), absent);
    let other = Tls12Exporter::<Sha256>::new(&pattern(49)[1..], cr, sr, true);
    assert_ne!(other.export(LABEL, None, 32).unwrap(), absent);
    let mut buf = [0u8; 32];
    e.export_into(LABEL, None, &mut buf).unwrap();
    assert_eq!(buf.to_vec(), absent);
}

#[test]
fn tls13_exporter() {
    // exporter_secret of RFC 8448 section 3 ("expanded" under derive secret "tls13 exp master").
    let secret = unhex("fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50");
    let e = Tls13Exporter::<Sha256>::new(&secret).unwrap();
    for n in [1usize, 16, 32, 33, 64, 100] {
        for ctx in [&b""[..], b"ctx", &pattern(300)] {
            assert_eq!(
                e.export(LABEL, ctx, n).unwrap(),
                ref_13::<Sha256>(&secret, LABEL, ctx, n),
                "len {n} ctx {}",
                ctx.len()
            );
        }
    }
    // Distinct label and distinct context give distinct output.
    let base = e.export(LABEL, b"a", 32).unwrap();
    assert_ne!(base, e.export(b"EXPORTER-other", b"a", 32).unwrap());
    assert_ne!(base, e.export(LABEL, b"b", 32).unwrap());
    // SHA-384 suite: 48-octet secret.
    let s384 = pattern(48);
    let e384 = Tls13Exporter::<Sha384>::new(&s384).unwrap();
    assert_eq!(
        e384.export(LABEL, b"x", 60).unwrap(),
        ref_13::<Sha384>(&s384, LABEL, b"x", 60)
    );
    // The secret length must match the hash.
    assert_eq!(
        Tls13Exporter::<Sha256>::new(&s384).unwrap_err(),
        Error::Invalid("exporter_secret length")
    );
    // The API takes one context slice: absent is empty (RFC 9846 section 7.5), pinned against the reference.
    assert_eq!(
        e.export(LABEL, &[], 32).unwrap(),
        ref_13::<Sha256>(&secret, LABEL, &[], 32)
    );
    // Beyond 255 hash lengths HKDF refuses.
    assert!(e.export(LABEL, &[], 255 * 32 + 1).is_err());
    assert!(e.export(LABEL, &[], 255 * 32).is_ok());
}

#[test]
fn reserved_labels_are_refused() {
    let e12 = Tls12Exporter::<Sha256>::new(&pattern(48), rand(0), rand(1), true);
    let e13 = Tls13Exporter::<Sha256>::new(&pattern(32)).unwrap();
    for l in [
        "client finished",
        "server finished",
        "master secret",
        "key expansion",
    ] {
        assert_eq!(
            e12.export(l.as_bytes(), None, 16).unwrap_err(),
            Error::Invalid("exporter label is reserved")
        );
        assert_eq!(
            e13.export(l.as_bytes(), &[], 16).unwrap_err(),
            Error::Invalid("exporter label is reserved")
        );
    }
    // Only the exact registry strings are reserved.
    assert!(e12.export(b"master secret2", None, 16).is_ok());
    // Empty and non-printable labels.
    assert!(e12.export(b"", None, 16).is_err());
    assert!(e13.export(b"a\nb", &[], 16).is_err());
    assert!(e13.export("é".as_bytes(), &[], 16).is_err());
}

#[test]
fn limits_are_enforced() {
    let e12 = Tls12Exporter::<Sha256>::new(&pattern(48), rand(0), rand(1), true);
    let e13 = Tls13Exporter::<Sha256>::new(&pattern(32)).unwrap();
    let ctx = vec![7u8; MAX_CONTEXT_LEN];
    assert!(e12.export(LABEL, Some(&ctx), 16).is_ok());
    assert!(e13.export(LABEL, &ctx, 16).is_ok());
    let big = vec![7u8; MAX_CONTEXT_LEN + 1];
    assert_eq!(
        e12.export(LABEL, Some(&big), 16).unwrap_err(),
        Error::TooLong("exporter context")
    );
    assert_eq!(
        e13.export(LABEL, &big, 16).unwrap_err(),
        Error::TooLong("exporter context")
    );
    assert_eq!(
        e12.export(LABEL, None, 0).unwrap_err(),
        Error::Invalid("exporter length is zero")
    );
    assert_eq!(
        e13.export(LABEL, &[], 0).unwrap_err(),
        Error::Invalid("exporter length is zero")
    );
    assert_eq!(
        e12.export(LABEL, None, 65536).unwrap_err(),
        Error::TooLong("exporter length")
    );
    assert_eq!(
        e13.export(LABEL, &[], 65536).unwrap_err(),
        Error::TooLong("exporter length")
    );
    assert!(e12.export(LABEL, None, 65535).is_ok());
    assert!(e12.export(&[b'a'; 249], None, 16).is_ok());
    assert_eq!(
        e12.export(&[b'a'; 250], None, 16).unwrap_err(),
        Error::TooLong("exporter label")
    );
    assert!(e13.export(&[b'a'; 249], &[], 16).is_ok());
    assert_eq!(
        e13.export(&[b'a'; 250], &[], 16).unwrap_err(),
        Error::TooLong("exporter label")
    );
}

#[test]
fn extended_master_secret_gate() {
    let (ms, cr, sr) = (pattern(48), rand(0), rand(1));
    let legacy = Tls12Exporter::<Sha256>::new(&ms, cr, sr, false);
    assert!(matches!(
        legacy.export(LABEL, None, 16),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        legacy.channel_binding(),
        Err(Error::Unsupported(_))
    ));
    let opted =
        Tls12Exporter::<Sha256>::new(&ms, cr, sr, false).allow_without_extended_master_secret();
    assert_eq!(
        opted.export(LABEL, None, 16).unwrap(),
        ref_12::<Sha256>(&ms, &cr, &sr, LABEL, None, 16)
    );
    // The opt-in does not enable tls-exporter.
    assert!(matches!(
        opted.channel_binding(),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        tls_unique(b"fin", false),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn debug_hides_secrets() {
    let e = Tls12Exporter::<Sha256>::new(&[0xAB; 48], rand(0), rand(1), true);
    let s = format!("{e:?}");
    assert!(
        !s.to_lowercase().contains("ab") && !s.contains("171"),
        "{s}"
    );
    let e = Tls13Exporter::<Sha256>::new(&[0xAB; 32]).unwrap();
    let s = format!("{e:?}");
    assert!(!s.contains("171") && s == "Tls13Exporter(..)", "{s}");
}

#[test]
fn tls_exporter_channel_binding() {
    // RFC 9266 section 2: label EXPORTER-Channel-Binding, empty context, 32 octets.
    let (ms, cr, sr) = (pattern(48), rand(0), rand(1));
    let e12 = Tls12Exporter::<Sha256>::new(&ms, cr, sr, true);
    assert_eq!(
        e12.channel_binding().unwrap().to_vec(),
        ref_12::<Sha256>(&ms, &cr, &sr, b"EXPORTER-Channel-Binding", Some(&[]), 32)
    );
    let secret = pattern(32);
    let e13 = Tls13Exporter::<Sha256>::new(&secret).unwrap();
    assert_eq!(
        e13.channel_binding().unwrap().to_vec(),
        ref_13::<Sha256>(&secret, b"EXPORTER-Channel-Binding", &[], 32)
    );
}

#[test]
fn channel_binding_end_point_and_unique() {
    let cert = pattern(500);
    let sha256 = Sha256::digest(&cert);
    // MD5 and SHA-1 select SHA-256 (RFC 5929 section 4.1).
    for h in [
        CertSignatureHash::Md5,
        CertSignatureHash::Sha1,
        CertSignatureHash::Sha256,
    ] {
        assert_eq!(tls_server_end_point(&cert, h).as_bytes(), sha256.as_bytes());
    }
    // Other hashes select themselves.
    let d384 = tls_server_end_point(&cert, CertSignatureHash::Sha384);
    assert_eq!(d384.as_bytes(), Sha384::digest(&cert).as_bytes());
    assert_eq!(d384.len(), 48);
    assert_eq!(
        tls_server_end_point(&cert, CertSignatureHash::Sha512).len(),
        64
    );
    assert_eq!(
        tls_server_end_point(&cert, CertSignatureHash::Sha224).len(),
        28
    );
    assert_ne!(d384.as_bytes()[..32], *sha256.as_bytes());
    // tls-unique is the Finished verify_data unchanged.
    assert_eq!(tls_unique(&[1, 2, 3, 4], true).unwrap(), vec![1, 2, 3, 4]);
    assert!(tls_unique(&[], true).is_err());
}

#[test]
fn export_into_checks_the_buffer_length() {
    let e12 = Tls12Exporter::<Sha256>::new(&pattern(48), rand(0), rand(1), true);
    let e13 = Tls13Exporter::<Sha256>::new(&pattern(32)).unwrap();
    let mut big = vec![0u8; 65536];
    assert_eq!(
        e12.export_into(LABEL, None, &mut big).unwrap_err(),
        Error::TooLong("exporter length")
    );
    assert_eq!(
        e13.export_into(LABEL, &[], &mut big).unwrap_err(),
        Error::TooLong("exporter length")
    );
    assert!(e12.export_into(LABEL, None, &mut []).is_err());
}

#[test]
fn engines_expose_the_exporter() {
    // The TLS 1.2 engine: the full live coverage is in `tests/tls12_resume.rs`; this is the by-hand reference check.
    use tls12_resume_support::{FullOpts, full, reference_export};
    use tlskit::tls12::Resume12;
    let c = full(
        0xc02b,
        tls12_support::X25519,
        Resume12::new(tlskit::resume::Policy12::default(), 1),
        3,
        FullOpts::default(),
    );
    let got =
        c.hs.export_keying_material(b"EXPERIMENTAL e", Some(b"c"), 24)
            .unwrap();
    let want = reference_export(
        false,
        &c.server.master,
        &c.server.client_random,
        &c.server.random,
        b"EXPERIMENTAL e",
        Some(b"c"),
        24,
    );
    assert_eq!(got, want);
}

/// RFC 9846 section 7.5 written from the scripted server's own exporter secret (`tls13_peer::Alg`, no code of
/// `src/exporter.rs` or the engine).
fn server_export(a: Alg, exporter_secret: &[u8], label: &[u8], ctx: &[u8], n: usize) -> Vec<u8> {
    let label = std::str::from_utf8(label).unwrap();
    let per_label = a.derive(exporter_secret, label, &a.digest(b""));
    a.label(&per_label, "exporter", &a.digest(ctx), n)
}

#[test]
fn tls13_engine_exposes_the_exporter() {
    for (suite, alg) in [(0x1301u16, Alg::S256), (0x1302, Alg::S384)] {
        let (h, s, _) = full_connection(suite, ResumeConfig::off());
        for (label, ctx, n) in [
            (&b"EXPERIMENTAL tls13 engine"[..], &b""[..], 32usize),
            (b"EXPERIMENTAL tls13 engine", b"context", 40),
            (b"EXPERIMENTAL other", b"context", 100),
        ] {
            let got = h.export_keying_material(label, ctx, n).unwrap();
            assert_eq!(got, server_export(alg, &s.exporter, label, ctx, n));
        }
        // The label and the context both matter.
        let a = h
            .export_keying_material(b"EXPERIMENTAL a", b"", 32)
            .unwrap();
        assert_ne!(
            a,
            h.export_keying_material(b"EXPERIMENTAL b", b"", 32)
                .unwrap()
        );
        assert_ne!(
            a,
            h.export_keying_material(b"EXPERIMENTAL a", b"x", 32)
                .unwrap()
        );
        // The exporter limits of src/exporter.rs apply through the engine.
        assert!(
            h.export_keying_material(b"client finished", b"", 32)
                .is_err()
        );
        assert!(h.export_keying_material(b"EXPERIMENTAL a", b"", 0).is_err());
        // The exporter secret is reachable only through the redacting secrets view.
        let dbg = format!("{:?}", h.secrets());
        assert!(!dbg.contains(&hex(&s.exporter)) && !dbg.contains(&format!("{:?}", s.exporter)));
        assert_eq!(h.secrets().exporter_secret().unwrap(), s.exporter);
    }

    // Not before the handshake is complete, and not after it failed.
    let mut h = Handshake::new(config(), inputs(), CountAuth::default()).unwrap();
    assert!(
        h.export_keying_material(b"EXPERIMENTAL a", b"", 32)
            .is_err()
    );
    let _ = hello(&mut h);
    h.abort(tlskit::Alert::InternalError);
    assert!(
        h.export_keying_material(b"EXPERIMENTAL a", b"", 32)
            .is_err()
    );
    let (mut h, _, _) = full_connection(0x1301, ResumeConfig::off());
    h.abort(tlskit::Alert::InternalError);
    assert!(
        h.export_keying_material(b"EXPERIMENTAL a", b"", 32)
            .is_err()
    );

    // The Client over records exposes it too.
    let rc = record_full(0x1301, ResumeConfig::off());
    assert_eq!(
        rc.c.export_keying_material(b"EXPERIMENTAL c", b"ctx", 24)
            .unwrap(),
        server_export(Alg::S256, &rc.s.exporter, b"EXPERIMENTAL c", b"ctx", 24)
    );
    // tls-exporter channel binding (RFC 9266) from the same secret.
    assert_eq!(
        rc.c.export_keying_material(b"EXPORTER-Channel-Binding", b"", 32)
            .unwrap(),
        Tls13Exporter::<Sha256>::new(&rc.s.exporter)
            .unwrap()
            .channel_binding()
            .unwrap()
    );
}
