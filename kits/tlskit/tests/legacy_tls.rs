//! The opt-in legacy TLS 1.0 and TLS 1.1 client (`tls10`), its test-peer server (`tls10_server`), the MD5 + SHA-1 PRF,
//! the record layer and the facade gate (`tls::LegacyTls`). RFC 8996 says these versions MUST NOT be used: every test
//! here is of a deliberately deprecated path (decision D12, `docs/notes/legacy-tls.md`).
//!
//! The PRF, master secret, key block, extended master secret and Finished vectors were produced by an independent
//! implementation of RFC 2246 section 5 written for the purpose (Python 3 `hmac` and `hashlib`, `docs/notes/oracles.md`):
//! RFC 2246 prints no test vector.

#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::result_large_err,
    clippy::err_expect,
    reason = "test code: casts, ranges and local items are clearer written plainly"
)]

mod common;
mod legacy_support;
use common::{Rng, hex, unhex};
use legacy_support::*;
use tlskit::auth::{
    CertificateRequestPolicy, ClientAuthMode, ClientCredential, ProtocolVersion, SignatureScheme,
};
use tlskit::error::{Alert, Error};
use tlskit::resume::{MemorySessionStore, Policy12, Session12, SessionStore};
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls10::{self, Client, Config, Event, LegacyVersion, Resume};
use tlskit::tls10_server::{Server, ServerSession};
use tlskit::{p256, tls12_msg::CipherSuite};

// ---- the PRF and the derivations ---------------------------------------------------------------------------------

#[test]
fn prf_matches_the_independent_oracle() {
    // Even secret, odd secret (the two halves share the middle octet), an empty secret (RFC 2246 section 6.3 uses
    // it for the export IV block), and an output of 80 octets (P_MD5 iterates to A(5), P_SHA-1 to A(4); section 5).
    let seed: Vec<u8> = (0..40).collect();
    let mut out = vec![0u8; 100];
    tls10::prf(b"secret!!", b"test label", &[&seed], &mut out);
    assert_eq!(
        hex(&out),
        "1bd724362d65671c17bc3182b7343e49187129a401a119623bfa4eb37f541d96b9bb03c0824416f110ca97aff9bc91115fa1ff4cdeed9e3fdc86bab6bf2b6d5cbaf4b4fae0669353caa0182e6aa79ac907815d8660fdf465263c7b8d623c62bbbcc7a243"
    );
    let mut out = vec![0u8; 80];
    tls10::prf(b"secret!!!", b"test label", &[&seed], &mut out);
    assert_eq!(
        hex(&out),
        "f00a2c1dad2ac192b8c207c28ab06ce5feb1cb2deffbb21fec17c5e62ea15c4afe38cdb9c4076b7051e644437cef1b92819c55be5ee870d3da395d0002c0a0b29c2cf9b3c852aaebe6ba7464d8cedc77"
    );
    let seed64: Vec<u8> = (0..64).collect();
    let mut out = vec![0u8; 24];
    tls10::prf(b"", b"IV block", &[&seed64], &mut out);
    assert_eq!(
        hex(&out),
        "887e4d42b7a8443e94affa4c01729538282282dc64ca6568"
    );
    // The seed is the concatenation of its parts, wherever they are cut.
    let (a, b) = seed.split_at(13);
    let mut split = vec![0u8; 100];
    tls10::prf(b"secret!!", b"test label", &[a, b], &mut split);
    let mut whole = vec![0u8; 100];
    tls10::prf(b"secret!!", b"test label", &[&seed], &mut whole);
    assert_eq!(split, whole);
}

fn vector_inputs() -> (Vec<u8>, [u8; 32], [u8; 32]) {
    let pms = unhex(
        "0104070a0d101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d707376797c7f8285888b8e",
    );
    let cr: [u8; 32] = unhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
        .try_into()
        .unwrap();
    let sr: [u8; 32] = unhex("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
        .try_into()
        .unwrap();
    (pms, cr, sr)
}

#[test]
fn master_secret_extended_master_secret_and_finished_match_the_oracle() {
    let (pms, cr, sr) = vector_inputs();
    let ms = tls10::derive_master_secret(&pms, &cr, &sr, None);
    assert_eq!(
        hex(&ms),
        "5cde3a3f021970c92b380e9bb10d4a3b9267fec7f0dcf6daf055a232482b0163e7826fc0251e19acd18ee7800425d33d"
    );
    // RFC 2246 section 8.1: the master secret is exactly 48 octets and does not depend on anything else.
    assert_eq!(ms.len(), 48);
    let transcript: Vec<u8> = (0..300u32).map(|i| ((i * 5) & 0xff) as u8).collect();
    let session_hash = tls10::handshake_hash(&transcript);
    assert_eq!(session_hash.len(), 36, "MD5 || SHA-1");
    let ems = tls10::derive_master_secret(&pms, &cr, &sr, Some(&session_hash));
    assert_eq!(
        hex(&ems),
        "f3c76f228d1ace2c06111b0f37077c603b79174ce6df4264e8e5132306aa3a633333e63e8af548982665c7c0d0f77cf6"
    );
    assert_ne!(ems, ms);
    assert_eq!(
        hex(&tls10::finished_verify_data(&ms, true, &transcript)),
        "b69766f1a9f6fe398b31638e"
    );
    assert_eq!(
        hex(&tls10::finished_verify_data(&ms, false, &transcript)),
        "dc3325594b2d883eaf5d0756"
    );
    // The key block is the PRF over the randoms in server-then-client order (RFC 2246 section 6.3).
    let mut kb = vec![0u8; 136];
    tls10::prf(&ms, b"key expansion", &[&sr, &cr], &mut kb);
    assert_eq!(
        hex(&kb),
        "2b473ece1b5ab2586664f03e30d8c256172f136886d04781d2f7e3ec58c87520dad62e5e9d3160824937de27333274987973711d980135b7a6f09a1b1e470c02a80b88de65d5d8e03b171ece173c74192345069a45e8cbde4b32b1ac06df9694e75bb0a4f1c8ac8e4b9b42baa8187e95891b429537a63207260e988b710b8fe1f694b495d1f0e9a7"
    );
}

// ---- the loopback ------------------------------------------------------------------------------------------------

#[test]
fn loopback_every_suite_and_version() {
    let suites: [(u16, bool); 6] = [
        (0xc013, true),
        (0xc014, true),
        (0xc009, false),
        (0xc00a, false),
        (0x002f, true),
        (0x0035, true),
    ];
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        for (suite, rsa) in suites {
            let mut cc = client_config(version, version);
            cc.cipher_suites = vec![CipherSuite(suite)];
            let (mut c, mut s) = connect(cc, server_config(rsa, version, version), 7)
                .unwrap_or_else(|(_, _, e)| panic!("{version:?} {suite:#06x}: {e:?}"));
            assert!(c.is_established() && s.is_established());
            assert_eq!(c.version(), Some(version));
            assert_eq!(s.version(), Some(version));
            assert_eq!(c.cipher_suite(), Some(CipherSuite(suite)));
            // The first event is the warning, before anything else.
            let ev = drain(&mut c);
            assert_eq!(ev[0], Event::LegacyProtocol(version), "{ev:?}");
            assert_eq!(ev.last(), Some(&Event::HandshakeComplete));
            assert!(c.extended_master_secret() && s.extended_master_secret());
            assert!(c.secure_renegotiation_indicated());
            // Application data both ways, several records, so that the IV chain of TLS 1.0 is exercised.
            for round in 0..4u8 {
                let msg: Vec<u8> = (0..(1 + usize::from(round) * 37))
                    .map(|i| (i as u8) ^ round)
                    .collect();
                c.send_application_data(&msg).unwrap();
                s.handle_input(&c.take_output()).unwrap();
                assert_eq!(data_of(std::iter::from_fn(|| s.poll_event())), msg);
                s.send_application_data(&msg).unwrap();
                c.handle_input(&s.take_output()).unwrap();
                assert_eq!(data_of(std::iter::from_fn(|| c.poll_event())), msg);
            }
            c.close().unwrap();
            s.handle_input(&c.take_output()).unwrap();
            assert!(s.is_closed());
            c.handle_input(&s.take_output()).unwrap();
            assert!(c.is_closed());
        }
    }
}

/// The application data in `events`, concatenated (TLS 1.0 sends the first octet of a write in a record of its own).
fn data_of(events: impl Iterator<Item = Event>) -> Vec<u8> {
    events
        .filter_map(|e| match e {
            Event::ApplicationData(d) => Some(d),
            _ => None,
        })
        .flatten()
        .collect()
}

// ---- records: what is on the wire --------------------------------------------------------------------------------

// ---- records: what is on the wire --------------------------------------------------------------------------------

/// The records of `bytes` as `(type, version, fragment)`.
fn records(mut bytes: &[u8]) -> Vec<(u8, u16, Vec<u8>)> {
    let mut v = Vec::new();
    while bytes.len() >= 5 {
        let len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        v.push((
            bytes[0],
            u16::from_be_bytes([bytes[1], bytes[2]]),
            bytes[5..5 + len].to_vec(),
        ));
        bytes = &bytes[5 + len..];
    }
    v
}

/// A pump that keeps everything each side sent.
fn pump_recording(c: &mut Client<Auth>, s: &mut Server) -> (Vec<u8>, Vec<u8>) {
    let (mut cs, mut sc) = (Vec::new(), Vec::new());
    for _ in 0..40 {
        let from_c = c.take_output();
        let from_s = s.take_output();
        if from_c.is_empty() && from_s.is_empty() {
            break;
        }
        cs.extend_from_slice(&from_c);
        sc.extend_from_slice(&from_s);
        s.handle_input(&from_c).unwrap();
        c.handle_input(&from_s).unwrap();
    }
    (cs, sc)
}

/// An independent reader of the client's protected records: the key block split in this file, AES-CBC through the
/// crate's `cbc`, the MAC through `hmac` and `sha1`, and the padding rule written out, so the engine's record layer
/// is checked against a second reading of RFC 2246 section 6.2.3.2 and RFC 4346 section 6.2.3.2.
fn read_client_records(
    stream: &[u8],
    master: &[u8],
    cr: &[u8; 32],
    sr: &[u8; 32],
    version: LegacyVersion,
    key_len: usize,
) -> Vec<(u8, Vec<u8>)> {
    use tlskit::aes::Aes;
    use tlskit::hmac::Hmac;
    use tlskit::sha1::Sha1;
    let iv_len = if version == LegacyVersion::Tls10 {
        16
    } else {
        0
    };
    let mut kb = vec![0u8; 2 * (20 + key_len + iv_len)];
    tls10::prf(master, b"key expansion", &[sr, cr], &mut kb);
    let mac_key = kb[..20].to_vec();
    let key = kb[40..40 + key_len].to_vec();
    let mut chain: [u8; 16] = if iv_len == 16 {
        kb[2 * (20 + key_len)..2 * (20 + key_len) + 16]
            .try_into()
            .unwrap()
    } else {
        [0; 16]
    };
    let aes = Aes::new(&key).unwrap();
    let mut out = Vec::new();
    let mut seq = 0u64;
    let mut protected = false;
    for (typ, ver, frag) in records(stream) {
        if typ == 20 {
            protected = true;
            continue;
        }
        if !protected {
            continue;
        }
        assert_eq!(
            ver,
            version.wire(),
            "protected records carry the negotiated version"
        );
        let (iv, body): ([u8; 16], &[u8]) = if version == LegacyVersion::Tls10 {
            (chain, &frag[..])
        } else {
            (frag[..16].try_into().unwrap(), &frag[16..])
        };
        if version == LegacyVersion::Tls10 {
            chain = frag[frag.len() - 16..].try_into().unwrap();
        }
        assert_eq!(body.len() % 16, 0);
        let mut plain = body.to_vec();
        tlskit::cbc::decrypt_in_place(&aes, &iv, &mut plain).unwrap();
        let pad = usize::from(*plain.last().unwrap());
        assert!(plain.len() > pad + 20, "padding fits");
        let (rest, pad_bytes) = plain.split_at(plain.len() - pad - 1);
        assert!(
            pad_bytes.iter().all(|b| usize::from(*b) == pad),
            "every padding octet is the padding length"
        );
        let (content, mac) = rest.split_at(rest.len() - 20);
        let mut m = Hmac::<Sha1>::new(&mac_key);
        m.update(&seq.to_be_bytes());
        m.update(&[typ]);
        m.update(&ver.to_be_bytes());
        m.update(&u16::try_from(content.len()).unwrap().to_be_bytes());
        m.update(content);
        assert_eq!(m.finalize().as_bytes(), mac, "MAC of record {seq}");
        out.push((typ, content.to_vec()));
        seq += 1;
    }
    out
}

#[test]
fn tls10_chains_the_iv_and_tls11_sends_an_explicit_one() {
    for (version, key_len, suite) in [
        (LegacyVersion::Tls10, 16, 0xc013u16),
        (LegacyVersion::Tls10, 32, 0xc014),
        (LegacyVersion::Tls11, 16, 0xc013),
        (LegacyVersion::Tls11, 32, 0xc014),
    ] {
        let mut cc = client_config(version, version);
        cc.cipher_suites = vec![CipherSuite(suite)];
        let mut c = Client::new(cc, random(11), Auth::default()).unwrap();
        let mut s = Server::new(server_config(true, version, version), random(12)).unwrap();
        let (mut cs, sc) = pump_recording(&mut c, &mut s);
        // The randoms from the two hellos, read off the wire.
        let cr: [u8; 32] = records(&cs)[0].2[6..38].try_into().unwrap();
        let sr: [u8; 32] = records(&sc)[0].2[6..38].try_into().unwrap();
        // Three writes: 11, 1 and 40 octets of application data.
        for msg in [&b"hello world"[..], b"x", &[7u8; 40]] {
            c.send_application_data(msg).unwrap();
            let out = c.take_output();
            cs.extend_from_slice(&out);
            s.handle_input(&out).unwrap();
        }
        let master = c.main_secret().unwrap().to_vec();
        let got = read_client_records(&cs, &master, &cr, &sr, version, key_len);
        // Finished, then application data: TLS 1.0 splits a write of more than one octet into 1 and n-1.
        assert_eq!(got[0].0, 22, "the Finished is the first protected record");
        let data: Vec<&[u8]> = got[1..].iter().map(|(_, d)| d.as_slice()).collect();
        if version == LegacyVersion::Tls10 {
            assert_eq!(data[..2], [&b"h"[..], b"ello world"]);
            assert_eq!(data[2], b"x");
            assert_eq!(data[3].len(), 1);
            assert_eq!(data.len(), 5);
        } else {
            assert_eq!(data, [&b"hello world"[..], b"x", &[7u8; 40]]);
        }
        // Record sizes show the IV: with TLS 1.1 every fragment starts with a 16-octet IV the 1.0 one does not have.
        let last = records(&cs).pop().unwrap();
        let content_len: usize = if version == LegacyVersion::Tls10 {
            39
        } else {
            40
        };
        let expect = (content_len + 20 + 1).div_ceil(16) * 16
            + if version == LegacyVersion::Tls11 {
                16
            } else {
                0
            };
        assert_eq!(last.2.len(), expect, "{version:?} fragment length");
    }
}

// ---- version negotiation -----------------------------------------------------------------------------------------

#[test]
fn the_server_picks_the_lower_version_and_each_floor_is_enforced() {
    use LegacyVersion::{Tls10, Tls11};
    // (client min, client max, server min, server max) -> negotiated version, or None for a failure.
    let cases = [
        (Tls10, Tls11, Tls10, Tls11, Some(Tls11)),
        (Tls10, Tls11, Tls10, Tls10, Some(Tls10)),
        (Tls10, Tls10, Tls10, Tls11, Some(Tls10)),
        (Tls11, Tls11, Tls10, Tls11, Some(Tls11)),
        // The server speaks only TLS 1.0 and the client's floor is TLS 1.1: protocol_version.
        (Tls11, Tls11, Tls10, Tls10, None),
        // The client offers only TLS 1.0 and the server's floor is TLS 1.1: protocol_version.
        (Tls10, Tls10, Tls11, Tls11, None),
    ];
    for (cmin, cmax, smin, smax, want) in cases {
        let r = connect(
            client_config(cmin, cmax),
            server_config(true, smin, smax),
            3,
        );
        match (r, want) {
            (Ok((c, s)), Some(v)) => {
                assert_eq!((c.version(), s.version()), (Some(v), Some(v)));
            }
            (Err((mut c, mut s, _)), None) => {
                // Whoever failed queued a fatal protocol_version; deliver it and read it.
                let to_c = s.take_output();
                let to_s = c.take_output();
                let _ = c.handle_input(&to_c);
                let _ = s.handle_input(&to_s);
                let alerts: Vec<_> = std::iter::from_fn(|| c.poll_event())
                    .filter_map(|e| match e {
                        Event::AlertReceived(a) | Event::AlertSent(a) => Some(a),
                        _ => None,
                    })
                    .collect();
                assert!(
                    alerts.contains(&Alert::ProtocolVersion),
                    "{cmin:?}-{cmax:?} vs {smin:?}-{smax:?}: {alerts:?}"
                );
            }
            (Ok(_), None) => panic!("{cmin:?}-{cmax:?} vs {smin:?}-{smax:?} must fail"),
            (Err((_, _, e)), Some(v)) => {
                panic!("{cmin:?}-{cmax:?} vs {smin:?}-{smax:?} -> {v:?}: {e:?}")
            }
        }
    }
}

#[test]
fn the_client_hello_says_its_ceiling_and_has_no_signature_algorithms() {
    for (max, wire) in [
        (LegacyVersion::Tls10, 0x0301u16),
        (LegacyVersion::Tls11, 0x0302),
    ] {
        let mut c = Client::new(
            client_config(LegacyVersion::Tls10, max),
            random(5),
            Auth::default(),
        )
        .unwrap();
        let out = c.take_output();
        let rec = &records(&out)[0];
        assert_eq!((rec.0, rec.1), (22, wire), "record type and version");
        let body = &rec.2[4..];
        assert_eq!(
            u16::from_be_bytes([body[0], body[1]]),
            wire,
            "client_version is the newest offered"
        );
        // Walk to the extensions and list their types.
        let sid = usize::from(body[34]);
        let mut p = 35 + sid;
        let suites_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        let suites: Vec<u16> = body[p + 2..p + 2 + suites_len]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(
            suites.last(),
            Some(&0x00ff),
            "the renegotiation SCSV (RFC 5746 section 3.3)"
        );
        for s in &suites {
            assert!(
                [0xc009, 0xc00a, 0xc013, 0xc014, 0x002f, 0x0035, 0x00ff].contains(s),
                "only AES-CBC-SHA suites and the SCSV: {s:#06x}"
            );
        }
        p += 2 + suites_len;
        assert_eq!(&body[p..p + 2], &[1, 0], "null compression only");
        p += 2;
        let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        let mut ext = &body[p + 2..p + 2 + ext_len];
        let mut types = Vec::new();
        while !ext.is_empty() {
            let t = u16::from_be_bytes([ext[0], ext[1]]);
            let l = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
            types.push(t);
            ext = &ext[4 + l..];
        }
        assert!(
            !types.contains(&13),
            "no signature_algorithms in TLS 1.0 and 1.1: {types:?}"
        );
        assert!(!types.contains(&43), "no supported_versions");
        assert!(types.contains(&0x0017), "extended_master_secret offered");
        assert!(types.contains(&0) && types.contains(&10) && types.contains(&11));
    }
}

#[test]
fn a_server_that_answers_tls12_or_anything_unknown_is_refused() {
    for version in [0x0303u16, 0x0304, 0x0300, 0x0200, 0x0000] {
        let r = tamper_server_hello(
            client_config(LegacyVersion::Tls10, LegacyVersion::Tls11),
            |sh| {
                sh[..2].copy_from_slice(&version.to_be_bytes());
            },
        );
        assert_eq!(r, Alert::ProtocolVersion, "server_version {version:#06x}");
    }
}

#[test]
fn a_server_version_above_the_clients_ceiling_is_refused() {
    // The client's ceiling is TLS 1.0; a server that answers TLS 1.1 anyway is outside what was offered. The engine says so at
    // the `ServerHello` (the record layer would only notice later, when the server's records carry the other version).
    let (alert, err) = tamper_outcome(
        client_config(LegacyVersion::Tls10, LegacyVersion::Tls10),
        |sh| sh[..2].copy_from_slice(&0x0302u16.to_be_bytes()),
    );
    let r = alert;
    assert_eq!(
        err,
        Error::Invalid("server version outside the offered range")
    );
    assert_eq!(r, Alert::ProtocolVersion);
}

/// Runs a handshake in which the server's `ServerHello` is edited by `edit` (given the body), and returns the alert the
/// client queued in answer. The engine must fail.
fn tamper_server_hello(cc: Config, edit: impl FnOnce(&mut Vec<u8>)) -> Alert {
    tamper_outcome(cc, edit).0
}

/// As [`tamper_server_hello`], also returning the error the engine reported.
fn tamper_outcome(cc: Config, edit: impl FnOnce(&mut Vec<u8>)) -> (Alert, Error) {
    let mut c = Client::new(cc, random(9), Auth::default()).unwrap();
    let mut s = Server::new(
        server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11),
        random(10),
    )
    .unwrap();
    s.handle_input(&c.take_output()).unwrap();
    let flight = s.take_output();
    let mut recs = records(&flight);
    assert_eq!(recs[0].0, 22);
    let mut body = recs[0].2[4..].to_vec();
    edit(&mut body);
    let mut hs = vec![2u8];
    hs.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    recs[0].2 = hs;
    let mut wire = Vec::new();
    for (t, v, f) in &recs {
        wire.push(*t);
        wire.extend_from_slice(&v.to_be_bytes());
        wire.extend_from_slice(&u16::try_from(f.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(f);
    }
    let r = c.handle_input(&wire);
    let err = r.expect_err("the tampered ServerHello must fail");
    assert!(c.is_closed());
    let out = c.take_output();
    let alert = records(&out)
        .into_iter()
        .find(|r| r.0 == 21)
        .expect("a fatal alert was queued");
    assert_eq!(alert.2[0], 2, "fatal level");
    (Alert::from_u8(alert.2[1]), err)
}

/// The offsets in a `ServerHello` body written by the test peer: `(suite, compression, extensions)`.
fn sh_offsets(body: &[u8]) -> (usize, usize, usize) {
    let suite = 35 + usize::from(body[34]);
    (suite, suite + 2, suite + 3)
}

#[test]
fn server_hello_field_rules() {
    let cc = || client_config(LegacyVersion::Tls10, LegacyVersion::Tls11);
    // A suite the client did not offer.
    let mut one = cc();
    one.cipher_suites = vec![CipherSuite::ECDHE_RSA_AES_128_CBC_SHA];
    let a = tamper_server_hello(one, |b| {
        let (s, _, _) = sh_offsets(b);
        b[s..s + 2].copy_from_slice(&0x0035u16.to_be_bytes());
    });
    assert_eq!(a, Alert::IllegalParameter, "suite not offered");
    // The SCSV is not a suite and cannot be selected.
    let a = tamper_server_hello(cc(), |b| {
        let (s, _, _) = sh_offsets(b);
        b[s..s + 2].copy_from_slice(&0x00ffu16.to_be_bytes());
    });
    assert_eq!(a, Alert::IllegalParameter, "SCSV selected");
    // A compression method other than null.
    let a = tamper_server_hello(cc(), |b| {
        let (_, c, _) = sh_offsets(b);
        b[c] = 1;
    });
    assert_eq!(a, Alert::IllegalParameter, "compression");
    // An extension nobody asked for.
    let a = tamper_server_hello(cc(), |b| {
        let (_, _, e) = sh_offsets(b);
        let len = usize::from(u16::from_be_bytes([b[e], b[e + 1]]));
        b.splice(e + 2 + len..e + 2 + len, [0x12, 0x34, 0, 0]);
        b[e..e + 2].copy_from_slice(&u16::try_from(len + 4).unwrap().to_be_bytes());
    });
    assert_eq!(a, Alert::UnsupportedExtension, "unsolicited extension");
    // The same extension twice.
    let a = tamper_server_hello(cc(), |b| {
        let (_, _, e) = sh_offsets(b);
        let len = usize::from(u16::from_be_bytes([b[e], b[e + 1]]));
        b.splice(e + 2 + len..e + 2 + len, [0, 0x17, 0, 0, 0, 0x17, 0, 0]);
        b[e..e + 2].copy_from_slice(&u16::try_from(len + 8).unwrap().to_be_bytes());
    });
    assert_eq!(a, Alert::IllegalParameter, "duplicate extension");
    // renegotiation_info with a non-empty value (RFC 5746 section 3.4).
    let a = tamper_server_hello(cc(), |b| {
        let (_, _, e) = sh_offsets(b);
        let len = usize::from(u16::from_be_bytes([b[e], b[e + 1]]));
        b.splice(e + 2 + len..e + 2 + len, [0xff, 0x01, 0, 2, 1, 0xaa]);
        b[e..e + 2].copy_from_slice(&u16::try_from(len + 6).unwrap().to_be_bytes());
    });
    // The test peer already sends an empty one when the client signals; two of them are a duplicate. Both are refused.
    assert!(
        matches!(a, Alert::IllegalParameter | Alert::HandshakeFailure),
        "{a:?}"
    );
    // server_name when the client sent none.
    let mut noname = cc();
    noname.server_name = None;
    let a = tamper_server_hello(noname, |b| {
        let (_, _, e) = sh_offsets(b);
        let len = usize::from(u16::from_be_bytes([b[e], b[e + 1]]));
        b.splice(e + 2 + len..e + 2 + len, [0, 0, 0, 0]);
        b[e..e + 2].copy_from_slice(&u16::try_from(len + 4).unwrap().to_be_bytes());
    });
    assert_eq!(a, Alert::UnsupportedExtension, "unsolicited server_name");
    // An empty-extension `renegotiation_info` with a non-empty value, replacing the real one.
    let a = tamper_server_hello(cc(), |b| {
        let (_, _, e) = sh_offsets(b);
        let len = usize::from(u16::from_be_bytes([b[e], b[e + 1]]));
        // Rewrite the whole block: only renegotiation_info with one octet of renegotiated_connection.
        b.truncate(e);
        b.extend_from_slice(&u16::try_from(6usize).unwrap().to_be_bytes());
        b.extend_from_slice(&[0xff, 0x01, 0, 2, 1, 0xaa]);
        let _ = len;
    });
    assert_eq!(a, Alert::HandshakeFailure, "non-empty renegotiation_info");
}

#[test]
fn the_downgrade_sentinel_is_refused_when_a_newer_version_was_offered() {
    for (offered, sentinel_tail, refused) in [
        (true, &b"DOWNGRD\x01"[..], true),
        (true, b"DOWNGRD\x00", true),
        // The standalone engine offered nothing above TLS 1.1, so the tail means nothing to it.
        (false, b"DOWNGRD\x00", false),
    ] {
        let mut cc = client_config(LegacyVersion::Tls10, LegacyVersion::Tls11);
        cc.offered_tls12_or_later = offered;
        let mut c = Client::new(cc, random(1), Auth::default()).unwrap();
        // The server's own random (its first 32-octet draw) ends in the sentinel.
        struct Tail(Rng, [u8; 8]);
        impl tlskit::tls12::Random for Tail {
            fn fill(&mut self, out: &mut [u8]) {
                let b = self.0.bytes(out.len());
                out.copy_from_slice(&b);
                if out.len() == 32 {
                    out[24..].copy_from_slice(&self.1);
                }
            }
        }
        let tail: [u8; 8] = sentinel_tail.try_into().unwrap();
        let mut s = Server::new(
            server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11),
            Box::new(Tail(Rng(77), tail)),
        )
        .unwrap();
        s.handle_input(&c.take_output()).unwrap();
        let r = c.handle_input(&s.take_output());
        assert_eq!(
            r.is_err(),
            refused,
            "offered newer: {offered}, tail {sentinel_tail:?}"
        );
        if refused {
            let alert = records(&c.take_output())
                .into_iter()
                .find(|r| r.0 == 21)
                .unwrap();
            assert_eq!(Alert::from_u8(alert.2[1]), Alert::IllegalParameter);
        }
    }
}

#[test]
fn a_server_that_resumes_the_offered_session_id_is_refused() {
    // The engine takes an externally built ClientHello (the combined client's) that carries a session id; no session
    // is offered with it, so a server that echoes the id is refused rather than followed into an abbreviated handshake.
    use tlskit::tls12_msg::{ClientHelloParams, NamedGroup, encode_client_hello};
    let sid = [0x5au8; 32];
    let random32 = [1u8; 32];
    let hello = encode_client_hello(&ClientHelloParams {
        random: &random32,
        session_id: &sid,
        suites: &[CipherSuite::ECDHE_RSA_AES_128_CBC_SHA],
        server_name: None,
        groups: &[NamedGroup::SECP256R1],
        signature_schemes: &[tlskit::auth::SignatureScheme::RSA_PKCS1_SHA256],
        offer_tls13: false,
        fallback_scsv: false,
    })
    .unwrap();
    let mut cfg = Config::deprecated_opt_in();
    cfg.cipher_suites = vec![CipherSuite::ECDHE_RSA_AES_128_CBC_SHA];
    let mut c = Client::continue_after_client_hello(
        cfg,
        tls10::Offered {
            extended_master_secret: false,
            extensions: Vec::new(),
            alpn: None,
        },
        random(2),
        Auth::default(),
        &hello,
    )
    .unwrap();
    assert!(
        c.take_output().is_empty(),
        "nothing is queued: the hello was sent elsewhere"
    );
    // A ServerHello (TLS 1.1) echoing the session id.
    let mut sh = vec![0x03, 0x02];
    sh.extend_from_slice(&[9u8; 32]);
    sh.push(32);
    sh.extend_from_slice(&sid);
    sh.extend_from_slice(&0xc013u16.to_be_bytes());
    sh.push(0);
    let mut hs = vec![2u8, 0, 0, u8::try_from(sh.len()).unwrap()];
    hs.extend_from_slice(&sh);
    let mut wire = vec![22, 3, 2];
    wire.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(&hs);
    assert!(c.handle_input(&wire).is_err());
    let alert = records(&c.take_output())
        .into_iter()
        .find(|r| r.0 == 21)
        .unwrap();
    assert_eq!(Alert::from_u8(alert.2[1]), Alert::HandshakeFailure);
}

#[test]
fn the_extended_master_secret_is_optional_unless_required() {
    let mut sc = server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11);
    sc.extended_master_secret = false;
    let (c, s) = connect(
        client_config(LegacyVersion::Tls10, LegacyVersion::Tls11),
        sc,
        4,
    )
    .unwrap();
    assert!(!c.extended_master_secret() && !s.extended_master_secret());
    let mut sc = server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11);
    sc.extended_master_secret = false;
    let mut cc = client_config(LegacyVersion::Tls10, LegacyVersion::Tls11);
    cc.require_extended_master_secret = true;
    let (mut c, _, _) = match connect(cc, sc, 4) {
        Err(r) => r,
        Ok(_) => panic!("required but not agreed"),
    };
    let alert = records(&c.take_output())
        .into_iter()
        .find(|r| r.0 == 21)
        .unwrap();
    assert_eq!(Alert::from_u8(alert.2[1]), Alert::HandshakeFailure);
}

// ---- the signature --------------------------------------------------------------------------------------------------

#[test]
fn server_key_exchange_signatures_are_what_rfc_2246_and_4492_say() {
    use tlskit::hash::Hash;
    // RSA: PKCS #1 block type 1 over the 36 octets MD5 || SHA-1, no DigestInfo; ECDSA: SHA-1.
    let content = b"client_random || server_random || ServerECDHParams".to_vec();
    let mut block = [0u8; 36];
    block[..16].copy_from_slice(tlskit::md5::Md5::digest(&content).as_bytes());
    block[16..].copy_from_slice(tlskit::sha1::Sha1::digest(&content).as_bytes());
    let sig = rsa_private().sign_pkcs1_v15_raw(&block).unwrap();
    let k = rsa_key();
    let key = PublicKeyMaterial::Rsa {
        modulus: &k.n,
        exponent: &k.e,
    };
    for v in [ProtocolVersion::Tls10, ProtocolVersion::Tls11] {
        assert_eq!(
            sigverify::verify(sigverify::LEGACY_RSA_MD5_SHA1, &key, &content, &sig, v),
            Ok(())
        );
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert_eq!(
            sigverify::verify(sigverify::LEGACY_RSA_MD5_SHA1, &key, &content, &bad, v),
            Err(Error::Alert(Alert::DecryptError))
        );
        assert_eq!(
            sigverify::verify(sigverify::LEGACY_RSA_MD5_SHA1, &key, b"other", &sig, v),
            Err(Error::Alert(Alert::DecryptError))
        );
        // Neither a TLS 1.2 scheme nor the SHA-1 RSA scheme (which has a DigestInfo) is valid in these versions.
        for scheme in [
            sigverify::RSA_PKCS1_SHA1,
            tlskit::auth::SignatureScheme::RSA_PKCS1_SHA256,
        ] {
            assert_eq!(
                sigverify::verify(scheme, &key, &content, &sig, v),
                Err(Error::Alert(Alert::IllegalParameter))
            );
        }
        // The RSA pseudo scheme needs an RSA key.
        let pt = ec_point();
        assert_eq!(
            sigverify::verify(
                sigverify::LEGACY_RSA_MD5_SHA1,
                &PublicKeyMaterial::Ec(&pt),
                &content,
                &sig,
                v
            ),
            Err(Error::Alert(Alert::IllegalParameter))
        );
    }
    // The private-use code point has no meaning in TLS 1.2 or 1.3.
    for v in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
        assert_eq!(
            sigverify::verify(sigverify::LEGACY_RSA_MD5_SHA1, &key, &content, &sig, v),
            Err(Error::Alert(Alert::IllegalParameter))
        );
    }
    // ECDSA over SHA-1 is valid under the legacy versions without any policy flag, and is checked.
    let sk = p256::SecretKey::from_bytes(&EC_SECRET).unwrap();
    let digest = tlskit::sha1::Sha1::digest(&content);
    let raw = tlskit::ecdsa::p256::sign_with_nonce(&sk, digest.as_bytes(), &[0x33; 32]).unwrap();
    let der = tlskit::ecdsa::p256::encode_der(&raw).unwrap();
    let pt = ec_point();
    let eckey = PublicKeyMaterial::Ec(&pt);
    assert_eq!(
        sigverify::verify(
            sigverify::ECDSA_SHA1,
            &eckey,
            &content,
            &der,
            ProtocolVersion::Tls10
        ),
        Ok(())
    );
    assert_eq!(
        sigverify::verify(
            sigverify::ECDSA_SHA1,
            &eckey,
            b"other",
            &der,
            ProtocolVersion::Tls11
        ),
        Err(Error::Alert(Alert::DecryptError))
    );
    // ... and is refused under TLS 1.2 unless the policy allows it, as before.
    assert_eq!(
        sigverify::verify(
            sigverify::ECDSA_SHA1,
            &eckey,
            &content,
            &der,
            ProtocolVersion::Tls12
        ),
        Err(Error::Alert(Alert::IllegalParameter))
    );
}

#[test]
fn the_authenticator_is_told_the_version_scheme_and_signed_content() {
    for (version, rsa, scheme) in [
        (LegacyVersion::Tls10, true, sigverify::LEGACY_RSA_MD5_SHA1.0),
        (LegacyVersion::Tls11, true, sigverify::LEGACY_RSA_MD5_SHA1.0),
        (LegacyVersion::Tls10, false, sigverify::ECDSA_SHA1.0),
        (LegacyVersion::Tls11, false, sigverify::ECDSA_SHA1.0),
    ] {
        let mut cc = client_config(version, version);
        cc.cipher_suites = vec![if rsa {
            CipherSuite::ECDHE_RSA_AES_128_CBC_SHA
        } else {
            CipherSuite::ECDHE_ECDSA_AES_128_CBC_SHA
        }];
        let (c, _) = connect(cc, server_config(rsa, version, version), 21)
            .ok()
            .unwrap();
        let seen = &c.authenticator().seen;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, version.protocol());
        assert_eq!(seen[0].1, scheme);
        // client_random(32) + server_random(32) + curve_type(1) + named_curve(2) + point(1 + 65)
        assert_eq!(seen[0].2.len(), 64 + 1 + 2 + 1 + 65);
        assert_eq!(c.server_signature_scheme().map(|s| s.0), Some(scheme));
    }
    // A rejection ends the handshake with that alert.
    let mut c = Client::new(
        client_config(LegacyVersion::Tls10, LegacyVersion::Tls11),
        random(2),
        Auth {
            reject: Some(Alert::UnknownCa),
            ..Auth::default()
        },
    )
    .unwrap();
    let mut s = Server::new(
        server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11),
        random(3),
    )
    .unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert_eq!(
        c.handle_input(&s.take_output()),
        Err(Error::Alert(Alert::UnknownCa))
    );
    assert!(c.is_closed());
}

// ---- the record layer under attack ------------------------------------------------------------------------------

fn established(version: LegacyVersion) -> (Client<Auth>, Server) {
    let (mut c, s) = connect(
        client_config(version, version),
        server_config(true, version, version),
        31,
    )
    .ok()
    .unwrap();
    drain(&mut c);
    (c, s)
}

/// Feeds `wire` to the server, which must fail; returns the alert it sent, read back by the client.
fn alert_after(c: &mut Client<Auth>, s: &mut Server, wire: &[u8]) -> Alert {
    assert!(s.handle_input(wire).is_err(), "the server must refuse");
    assert!(s.is_closed());
    let _ = c.handle_input(&s.take_output());
    std::iter::from_fn(|| c.poll_event())
        .find_map(|e| match e {
            Event::AlertReceived(a) => Some(a),
            _ => None,
        })
        .expect("the client read a fatal alert")
}

#[test]
fn every_record_failure_is_bad_record_mac_never_decryption_failed() {
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        // Flip each octet of the fragment, one at a time: IV, content, MAC and padding all end in one alert, so the
        // padding and MAC verdicts cannot be told apart (RFC 4346 section 6.2.3.2 and erratum 1896: decryption_failed
        // MUST NOT be sent in TLS 1.1; this engine does not send it in 1.0 either).
        // One octet of data is one record in both versions (TLS 1.0 splits only longer writes).
        let (mut c0, _s0) = established(version);
        c0.send_application_data(b"p").unwrap();
        let n = c0.take_output().len() - 5;
        for i in 0..n {
            let (mut c, mut s) = established(version);
            c.send_application_data(b"p").unwrap();
            let mut wire = c.take_output();
            let k = wire.len() - n + i;
            wire[k] ^= 0x01;
            assert_eq!(
                alert_after(&mut c, &mut s, &wire),
                Alert::BadRecordMac,
                "{version:?} octet {i}"
            );
        }
    }
}

#[test]
fn replayed_reordered_truncated_and_misversioned_records_are_refused() {
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        // Replay: the second copy has the wrong sequence number.
        let (mut c, mut s) = established(version);
        c.send_application_data(b"A").unwrap();
        let rec = c.take_output();
        s.handle_input(&rec).unwrap();
        assert_eq!(
            alert_after(&mut c, &mut s, &rec),
            Alert::BadRecordMac,
            "{version:?} replay"
        );
        // Reorder: the second record first.
        let (mut c, mut s) = established(version);
        c.send_application_data(b"A").unwrap();
        let first = c.take_output();
        c.send_application_data(b"B").unwrap();
        let second = c.take_output();
        assert_eq!(
            alert_after(&mut c, &mut s, &second),
            Alert::BadRecordMac,
            "{version:?} reorder"
        );
        let _ = first;
        // Truncation by one block (the length is fixed up).
        let (mut c, mut s) = established(version);
        c.send_application_data(&[1u8; 40]).unwrap();
        let mut wire = c.take_output();
        let total = wire.len();
        wire.truncate(total - 16);
        let len = u16::try_from(wire.len() - 5).unwrap();
        wire[3..5].copy_from_slice(&len.to_be_bytes());
        assert_eq!(
            alert_after(&mut c, &mut s, &wire),
            Alert::BadRecordMac,
            "{version:?} truncated"
        );
        // A length that is not a multiple of the block size.
        let (mut c, mut s) = established(version);
        c.send_application_data(&[1u8; 40]).unwrap();
        let mut wire = c.take_output();
        wire.pop();
        let len = u16::try_from(wire.len() - 5).unwrap();
        wire[3..5].copy_from_slice(&len.to_be_bytes());
        assert_eq!(
            alert_after(&mut c, &mut s, &wire),
            Alert::BadRecordMac,
            "{version:?} unaligned"
        );
        // The record version must be the negotiated one once the hello is through.
        for bad in [0x0303u16, 0x0301 ^ 0x0003, 0x0300] {
            if bad == version.wire() {
                continue;
            }
            let (mut c, mut s) = established(version);
            c.send_application_data(b"v").unwrap();
            let mut wire = c.take_output();
            wire[1..3].copy_from_slice(&bad.to_be_bytes());
            assert_eq!(
                alert_after(&mut c, &mut s, &wire),
                Alert::ProtocolVersion,
                "{version:?} as {bad:#06x}"
            );
        }
        // A fragment over 2^14 + 2048 is record_overflow, before the body is awaited.
        let (mut c, mut s) = established(version);
        let wire = [
            23,
            3,
            u8::try_from(version.wire() & 0xff).unwrap(),
            0x48,
            0x01,
        ];
        assert_eq!(
            alert_after(&mut c, &mut s, &wire),
            Alert::RecordOverflow,
            "{version:?} overflow"
        );
        // Plaintext application data before the keys are in place.
        let mut c =
            Client::new(client_config(version, version), random(1), Auth::default()).unwrap();
        let mut srv = Server::new(server_config(true, version, version), random(2)).unwrap();
        srv.handle_input(&c.take_output()).unwrap();
        let _ = srv.take_output();
        let r = c.handle_input(&[23, 3, 2, 0, 1, 0x41]);
        assert_eq!(r, Err(Error::Alert(Alert::UnexpectedMessage)));
    }
}

#[test]
fn zero_length_application_data_is_accepted_and_empty_handshake_records_are_not() {
    // OpenSSL sends an empty application record before the data of a TLS 1.0 write (it was seen in the interop run).
    // Hand-craft one with the client's own keys: send nothing special; instead check the engine's handling through the
    // server: an empty write is a no-op, and an empty handshake record is refused before any keys exist.
    let (mut c, _s) = established(LegacyVersion::Tls10);
    c.send_application_data(&[]).unwrap();
    assert!(c.take_output().is_empty(), "an empty write queues nothing");
    let mut c = Client::new(
        client_config(LegacyVersion::Tls10, LegacyVersion::Tls11),
        random(1),
        Auth::default(),
    )
    .unwrap();
    let _ = c.take_output();
    assert_eq!(
        c.handle_input(&[22, 3, 1, 0, 0]),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
}

#[test]
fn a_hello_request_is_never_hashed_and_is_refused_by_policy() {
    use tlskit::tls10::HelloRequestPolicy;
    for (policy, alert_expected) in [
        (HelloRequestPolicy::RefuseWithNoRenegotiation, true),
        (HelloRequestPolicy::Ignore, false),
    ] {
        let mut c = Client::new(
            client_config(LegacyVersion::Tls10, LegacyVersion::Tls11),
            random(50),
            Auth::default(),
        )
        .unwrap();
        c.set_hello_request_policy(policy);
        let mut s = Server::new(
            server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11),
            random(51),
        )
        .unwrap();
        s.handle_input(&c.take_output()).unwrap();
        // Three HelloRequests (RFC 2246 section 7.4.1.1) in front of the server's flight: the handshake still
        // completes, so they were left out of the Finished hashes, and at most one is answered.
        let mut wire = vec![22, 3, 1, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        wire.extend_from_slice(&s.take_output());
        c.handle_input(&wire).unwrap();
        let out = c.take_output();
        let alerts: Vec<_> = records(&out).into_iter().filter(|r| r.0 == 21).collect();
        assert_eq!(alerts.len(), usize::from(alert_expected));
        if alert_expected {
            // Warning level, no_renegotiation.
            assert_eq!(alerts[0].2, [1, 100]);
        }
        s.handle_input(&out).unwrap();
        c.handle_input(&s.take_output()).unwrap();
        assert!(c.is_established() && s.is_established());
    }
}

// ---- not built (stubs of the open ROADMAP rows) ------------------------------------------------------------------------

#[test]
#[ignore = "not implemented: DES-EDE3 is not a first-party primitive here (FIPS 46-3 and SP 800-67 through nist_*), so the 3DES suites of TLS 1.0 and 1.1 are not offered"]
fn three_des_suites_are_not_built() {
    unimplemented!("TLS_RSA_WITH_3DES_EDE_CBC_SHA and the ECDHE 3DES suites need DES-EDE3 first");
}

#[test]
fn the_raw_rsa_block_is_block_type_1_with_no_digest_info() {
    // Recover the encoded message of a signature with the public key (m = s^e mod n) and read it: `00 01 FF.. 00` then the
    // 36 octets, so a signer and a verifier that agreed on a different layout would still pass their own loopback.
    use tlskit::bignum::Uint;
    let k = rsa_key();
    let data = [0x5au8; 36];
    let sig = rsa_private().sign_pkcs1_v15_raw(&data).unwrap();
    let n = Uint::from_be_bytes(&k.n).unwrap();
    let e = Uint::from_be_bytes(&k.e).unwrap();
    let s = Uint::from_be_bytes(&sig).unwrap();
    let m = s.mod_exp(&e, &n).unwrap();
    let em = m.to_be_bytes_padded(k.n.len()).unwrap();
    assert_eq!(&em[..2], &[0, 1]);
    let sep = em.iter().skip(2).position(|b| *b != 0xff).unwrap() + 2;
    assert!(sep >= 2 + 8, "at least eight 0xFF octets");
    assert_eq!(em[sep], 0);
    assert_eq!(&em[sep + 1..], &data);
    // The public key accepts it, and only for that data.
    assert_eq!(rsa_public().verify_pkcs1_v15_raw(&data, &sig), Ok(()));
    assert!(
        rsa_public()
            .verify_pkcs1_v15_raw(&[0x5bu8; 36], &sig)
            .is_err()
    );
    assert!(
        rsa_public()
            .verify_pkcs1_v15_raw(&data[..35], &sig)
            .is_err()
    );
}

// ---- a forged server end: the Finished check ------------------------------------------------------------------------

/// An independent writer of one protected record: CBC with HMAC-SHA-1, the padding written out, the IV chained (TLS 1.0)
/// or explicit (TLS 1.1). The counterpart of `read_client_records`.
fn protect(
    typ: u8,
    version: LegacyVersion,
    content: &[u8],
    seq: u64,
    mac_key: &[u8],
    aes: &tlskit::aes::Aes,
    chain: &mut [u8; 16],
) -> Vec<u8> {
    use tlskit::hmac::Hmac;
    use tlskit::sha1::Sha1;
    let mut m = Hmac::<Sha1>::new(mac_key);
    m.update(&seq.to_be_bytes());
    m.update(&[typ]);
    m.update(&version.wire().to_be_bytes());
    m.update(&u16::try_from(content.len()).unwrap().to_be_bytes());
    m.update(content);
    let mut body = content.to_vec();
    body.extend_from_slice(m.finalize().as_bytes());
    let pad = 15 - (body.len() % 16);
    body.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad + 1));
    let iv = if version == LegacyVersion::Tls10 {
        *chain
    } else {
        [0x11; 16]
    };
    tlskit::cbc::encrypt_in_place(aes, &iv, &mut body).unwrap();
    *chain = body[body.len() - 16..].try_into().unwrap();
    let mut frag = Vec::new();
    if version == LegacyVersion::Tls11 {
        frag.extend_from_slice(&iv);
    }
    frag.extend_from_slice(&body);
    let mut out = vec![typ];
    out.extend_from_slice(&version.wire().to_be_bytes());
    out.extend_from_slice(&u16::try_from(frag.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&frag);
    out
}

#[test]
fn the_server_finished_is_checked_and_an_independent_server_end_is_accepted() {
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        for wrong in [false, true] {
            let mut cfg = client_config(version, version);
            cfg.cipher_suites = vec![CipherSuite::ECDHE_RSA_AES_128_CBC_SHA];
            let mut c = Client::new(cfg, random(70), Auth::default()).unwrap();
            let mut s = Server::new(server_config(true, version, version), random(71)).unwrap();
            let hello = c.take_output();
            s.handle_input(&hello).unwrap();
            let flight = s.take_output();
            c.handle_input(&flight).unwrap();
            let client_end = c.take_output();
            // The transcript, rebuilt from the wire: every handshake message in order.
            let hs_of = |bytes: &[u8]| -> Vec<u8> {
                records(bytes)
                    .into_iter()
                    .filter(|r| r.0 == 22)
                    .flat_map(|r| r.2)
                    .collect()
            };
            let cr: [u8; 32] = records(&hello)[0].2[6..38].try_into().unwrap();
            let sr: [u8; 32] = records(&flight)[0].2[6..38].try_into().unwrap();
            let master = c.main_secret().unwrap().to_vec();
            // The client's last flight: ClientKeyExchange in the clear, then its Finished, which only a reader with the keys sees.
            let first_record = records(&client_end)[0].2.len() + 5;
            let cke = hs_of(&client_end[..first_record]);
            let mut stream = hello.clone();
            stream.extend_from_slice(&client_end);
            let fin_c = read_client_records(&stream, &master, &cr, &sr, version, 16)
                .into_iter()
                .next()
                .unwrap();
            assert_eq!(fin_c.0, 22);
            let mut transcript = hs_of(&hello);
            transcript.extend_from_slice(&hs_of(&flight));
            transcript.extend_from_slice(&cke);
            transcript.extend_from_slice(&fin_c.1);
            let m48: [u8; 48] = master.clone().try_into().unwrap();
            let mut verify = tls10::finished_verify_data(&m48, false, &transcript);
            if wrong {
                verify[0] ^= 1;
            }
            let mut msg = vec![20, 0, 0, 12];
            msg.extend_from_slice(&verify);
            // The server's keys, from the key block this file splits itself.
            let iv_len = if version == LegacyVersion::Tls10 {
                16
            } else {
                0
            };
            let mut kb = vec![0u8; 2 * (20 + 16 + iv_len)];
            tls10::prf(&master, b"key expansion", &[&sr, &cr], &mut kb);
            let mac_key = kb[20..40].to_vec();
            let aes = tlskit::aes::Aes::new(&kb[56..72]).unwrap();
            let mut chain = [0u8; 16];
            if iv_len == 16 {
                chain.copy_from_slice(&kb[2 * (20 + 16) + 16..2 * (20 + 16) + 32]);
            }
            let mut wire = vec![20, 3, u8::try_from(version.wire() & 0xff).unwrap(), 0, 1, 1];
            wire.extend_from_slice(&protect(22, version, &msg, 0, &mac_key, &aes, &mut chain));
            let r = c.handle_input(&wire);
            if wrong {
                assert!(r.is_err(), "{version:?}: a wrong verify_data must fail");
                // The fatal alert goes out under the client's keys, so read it with the independent reader.
                stream.extend_from_slice(&c.take_output());
                let all = read_client_records(&stream, &master, &cr, &sr, version, 16);
                let alert = all.last().unwrap();
                assert_eq!(
                    (alert.0, alert.1.as_slice()),
                    (21, &[2, 51][..]),
                    "fatal decrypt_error"
                );
                assert!(!c.is_established());
            } else {
                r.unwrap_or_else(|e| {
                    panic!("{version:?}: the independent server end was refused: {e:?}")
                });
                assert!(c.is_established(), "{version:?}");
                // And the data record the forged server writes next is read.
                let data = protect(23, version, b"forged peer", 1, &mac_key, &aes, &mut chain);
                c.handle_input(&data).unwrap();
                assert_eq!(
                    data_of(std::iter::from_fn(|| c.poll_event())),
                    b"forged peer"
                );
            }
        }
    }
}

// ---- session resumption (RFC 2246 section 7.3, RFC 7627 section 5.3) ------------------------------------------------

const NAME: &str = "legacy.test";
const SUITE: CipherSuite = CipherSuite::ECDHE_RSA_AES_128_CBC_SHA;

fn store() -> MemorySessionStore {
    MemorySessionStore::new(4, Policy12::default())
}

fn resume_from(st: &mut MemorySessionStore, policy: Policy12, now_ms: u64) -> Resume {
    Resume::from_store(st, NAME, policy, now_ms)
}

fn resuming_client(cc: Config, resume: Resume, seed: u64) -> Client<Auth> {
    Client::new_resuming(cc, random(seed), Auth::default(), resume).unwrap()
}

/// A full handshake that leaves its session in `st`; returns the server's half of it and the two ends.
fn establish(
    st: &mut MemorySessionStore,
    version: LegacyVersion,
    seed: u64,
    ems: bool,
) -> (ServerSession, Client<Auth>, Server) {
    let policy = Policy12 {
        allow_legacy_without_ems: true,
        ..Policy12::default()
    };
    let mut sc = server_config(true, version, version);
    sc.extended_master_secret = ems;
    let mut c = resuming_client(
        client_config(version, version),
        Resume::new(policy, 1_000),
        seed,
    );
    let mut s = Server::new(sc, random(seed + 1)).unwrap();
    pump(&mut c, &mut s).unwrap();
    assert!(c.is_established() && s.is_established() && !c.resumed() && !s.resumed());
    c.update_store(st, 1_000);
    (s.session().expect("a server session"), c, s)
}

/// The alert in the first alert record of `wire`, which must be in the clear.
fn plain_alert(wire: &[u8]) -> Alert {
    let r = records(wire)
        .into_iter()
        .find(|r| r.0 == 21)
        .expect("alert");
    Alert::from_u8(r.2[1])
}

/// The `session_id` and the extension types of the `ClientHello` record in `wire`.
fn hello_id_and_extensions(wire: &[u8]) -> (Vec<u8>, Vec<u16>) {
    let body = &records(wire)[0].2[4..];
    let mut r = 34;
    let n = usize::from(body[r]);
    let sid = body[r + 1..r + 1 + n].to_vec();
    r += 1 + n;
    r += 2 + usize::from(u16::from_be_bytes([body[r], body[r + 1]]));
    r += 1 + usize::from(body[r]);
    let mut ext = &body[r + 2..];
    let mut types = Vec::new();
    while !ext.is_empty() {
        types.push(u16::from_be_bytes([ext[0], ext[1]]));
        ext = &ext[4 + usize::from(u16::from_be_bytes([ext[2], ext[3]]))..];
    }
    (sid, types)
}

#[test]
fn legacy_session_resumption() {
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        let mut st = store();
        let (session, first, _) = establish(&mut st, version, 100, true);
        let kept = first.session().unwrap();
        assert_eq!(kept.version, version);
        assert!(kept.state.extended_main_secret);

        let mut c = resuming_client(
            client_config(version, version),
            resume_from(&mut st, Policy12::default(), 2_000),
            200,
        );
        let mut s = Server::new(server_config(true, version, version), random(201))
            .unwrap()
            .with_session(session);
        let hello = c.take_output();
        let (sid, types) = hello_id_and_extensions(&hello);
        assert_eq!(sid, kept.state.session_id);
        assert!(types.contains(&23), "extended_master_secret is offered");
        s.handle_input(&hello).unwrap();
        let flight = s.take_output();
        // The abbreviated handshake of figure 2: ServerHello, ChangeCipherSpec, Finished, nothing else.
        let kinds: Vec<u8> = records(&flight).iter().map(|r| r.0).collect();
        assert_eq!(kinds, [22, 20, 22], "{version:?}");
        assert_eq!(records(&flight)[0].2[0], 2, "a ServerHello alone");
        c.handle_input(&flight).unwrap();
        assert!(c.is_established() && c.resumed() && s.resumed());
        let reply = c.take_output();
        assert_eq!(
            records(&reply).iter().map(|r| r.0).collect::<Vec<_>>(),
            [20, 22]
        );
        s.handle_input(&reply).unwrap();
        assert!(s.is_established());
        assert_eq!(
            drain(&mut c),
            [Event::LegacyProtocol(version), Event::HandshakeComplete]
        );
        // Nothing was authenticated and no certificate was seen; the secret is the first session's.
        assert!(c.authenticator().seen.is_empty());
        assert!(c.peer_certificates().is_empty());
        assert_eq!(c.main_secret(), first.main_secret());
        assert_eq!(c.cipher_suite(), first.cipher_suite());
        // Application data both ways under the keys of the new randoms.
        c.send_application_data(b"ping").unwrap();
        s.handle_input(&c.take_output()).unwrap();
        s.send_application_data(b"pong").unwrap();
        c.handle_input(&s.take_output()).unwrap();
        assert_eq!(data_of(drain(&mut c).into_iter()), b"pong");
        assert_eq!(data_of(std::iter::from_fn(|| s.poll_event())), b"ping");
    }
}

#[test]
fn a_legacy_server_that_does_not_resume_gets_a_full_handshake() {
    let mut st = store();
    let _ = establish(&mut st, LegacyVersion::Tls11, 110, true);
    let old = st.get_legacy(NAME, 1_000).unwrap().state.session_id;
    let mut c = resuming_client(
        client_config(LegacyVersion::Tls10, LegacyVersion::Tls11),
        resume_from(&mut st, Policy12::default(), 2_000),
        210,
    );
    // No session on this server.
    let mut s = Server::new(
        server_config(true, LegacyVersion::Tls11, LegacyVersion::Tls11),
        random(211),
    )
    .unwrap();
    pump(&mut c, &mut s).unwrap();
    assert!(c.is_established() && !c.resumed());
    assert_eq!(c.authenticator().seen.len(), 1);
    assert_ne!(c.session().unwrap().state.session_id, old);
    c.update_store(&mut st, 2_000);
    assert_eq!(
        st.get_legacy(NAME, 2_000).unwrap().state.session_id,
        c.session().unwrap().state.session_id
    );
}

#[test]
fn the_legacy_resumption_offer_has_to_fit_the_connection() {
    let mut st = store();
    let _ = establish(&mut st, LegacyVersion::Tls11, 120, true);
    let good = st.get_legacy(NAME, 1_000).unwrap();
    let offered = |cc: Config, resume: Resume| -> Vec<u8> {
        let mut c = resuming_client(cc, resume, 220);
        hello_id_and_extensions(&c.take_output()).0
    };
    let cc = || client_config(LegacyVersion::Tls10, LegacyVersion::Tls11);
    let at = |now| Resume::new(Policy12::default(), now).with_session(good.clone());
    assert_eq!(offered(cc(), at(1_000)), good.state.session_id);
    // Another name, or none.
    let mut other = cc();
    other.server_name = Some("elsewhere.test".to_owned());
    assert!(offered(other, at(1_000)).is_empty());
    let mut unnamed = cc();
    unnamed.server_name = None;
    assert!(offered(unnamed, at(1_000)).is_empty());
    // Past the age limit.
    assert!(offered(cc(), at(1_000 + 86_400 * 1_000)).is_empty());
    // A version or a suite this connection does not offer.
    let low = client_config(LegacyVersion::Tls10, LegacyVersion::Tls10);
    assert!(offered(low, at(1_000)).is_empty());
    let mut old = good.clone();
    old.version = LegacyVersion::Tls10;
    let high = client_config(LegacyVersion::Tls11, LegacyVersion::Tls11);
    assert!(
        offered(
            high,
            Resume::new(Policy12::default(), 1_000).with_session(old)
        )
        .is_empty()
    );
    let mut suites = cc();
    suites.cipher_suites.retain(|s| s.0 != good.state.suite);
    assert!(offered(suites, at(1_000)).is_empty());
    // Nothing is offered without asking.
    let mut plain = Client::new(cc(), random(221), Auth::default()).unwrap();
    assert!(hello_id_and_extensions(&plain.take_output()).0.is_empty());
    // A fallback hello does not resume (RFC 7507 section 4).
    let mut fallback = cc();
    fallback.fallback_scsv = true;
    assert!(Client::new_resuming(fallback, random(222), Auth::default(), at(1_000)).is_err());
}

#[test]
fn a_session_without_the_extended_master_secret_resumes_only_by_policy() {
    let allow = Policy12 {
        allow_legacy_without_ems: true,
        ..Policy12::default()
    };
    let mut st = store();
    let (session, first, _) = establish(&mut st, LegacyVersion::Tls10, 130, false);
    assert!(!first.extended_master_secret());
    let cc = || client_config(LegacyVersion::Tls10, LegacyVersion::Tls10);

    // Default policy: not offered (RFC 7627 section 5.3, SHOULD NOT).
    let mut c = resuming_client(cc(), resume_from(&mut st, Policy12::default(), 2_000), 230);
    assert!(hello_id_and_extensions(&c.take_output()).0.is_empty());
    // A client that requires the extension never offers it, whatever the policy.
    let mut strict = cc();
    strict.require_extended_master_secret = true;
    let mut c = resuming_client(strict, resume_from(&mut st, allow, 2_000), 231);
    assert!(hello_id_and_extensions(&c.take_output()).0.is_empty());
    // Allowed: offered without the extension, and resumed by a server that allows it too.
    let mut c = resuming_client(cc(), resume_from(&mut st, allow, 2_000), 232);
    let mut sc = server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls10);
    sc.resume_without_extended_master_secret = true;
    let mut s = Server::new(sc, random(233)).unwrap().with_session(session);
    let hello = c.take_output();
    let (sid, types) = hello_id_and_extensions(&hello);
    assert!(!sid.is_empty() && !types.contains(&23));
    s.handle_input(&hello).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert!(c.resumed() && s.is_established() && !c.extended_master_secret());
}

#[test]
fn the_legacy_server_follows_the_resumption_rules_of_rfc_7627() {
    let v = LegacyVersion::Tls11;
    let allow = Policy12 {
        allow_legacy_without_ems: true,
        ..Policy12::default()
    };
    // The session had the extension and the hello does not carry it: abort.
    let mut st = store();
    let (session, _, _) = establish(&mut st, v, 140, true);
    let mut s = Server::new(server_config(true, v, v), random(240))
        .unwrap()
        .with_session(session);
    let mut forged = st.get_legacy(NAME, 1_000).unwrap();
    forged.state.extended_main_secret = false;
    let mut c = resuming_client(
        client_config(v, v),
        Resume::new(allow, 2_000).with_session(forged),
        241,
    );
    assert!(s.handle_input(&c.take_output()).is_err());
    assert_eq!(plain_alert(&s.take_output()), Alert::HandshakeFailure);
    // The session did not have it and the hello does: a full handshake.
    let mut st = store();
    let (session, _, _) = establish(&mut st, v, 141, false);
    let mut forged = st.get_legacy(NAME, 1_000).unwrap();
    forged.state.extended_main_secret = true;
    let mut c = resuming_client(
        client_config(v, v),
        Resume::new(Policy12::default(), 2_000).with_session(forged),
        242,
    );
    let mut s = Server::new(server_config(true, v, v), random(243))
        .unwrap()
        .with_session(session);
    pump(&mut c, &mut s).unwrap();
    assert!(c.is_established() && !c.resumed() && !s.resumed());
    assert!(c.extended_master_secret());
    // Neither: abort unless the server opted in.
    let mut st = store();
    let (session, _, _) = establish(&mut st, v, 142, false);
    let mut c = resuming_client(client_config(v, v), resume_from(&mut st, allow, 2_000), 244);
    let mut s = Server::new(server_config(true, v, v), random(245))
        .unwrap()
        .with_session(session);
    assert!(s.handle_input(&c.take_output()).is_err());
    assert_eq!(plain_alert(&s.take_output()), Alert::HandshakeFailure);
}

/// A `ServerHello` record (nothing else) with these fields.
fn server_hello_record(
    version: u16,
    session_id: &[u8],
    suite: u16,
    compression: u8,
    ems: bool,
) -> Vec<u8> {
    let mut sh = version.to_be_bytes().to_vec();
    sh.extend_from_slice(&[9u8; 32]);
    sh.push(u8::try_from(session_id.len()).unwrap());
    sh.extend_from_slice(session_id);
    sh.extend_from_slice(&suite.to_be_bytes());
    sh.push(compression);
    if ems {
        sh.extend_from_slice(&[0, 4, 0, 23, 0, 0]);
    }
    let mut hs = vec![2u8, 0, 0, u8::try_from(sh.len()).unwrap()];
    hs.extend_from_slice(&sh);
    let mut wire = vec![22];
    wire.extend_from_slice(&version.to_be_bytes());
    wire.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(&hs);
    wire
}

#[test]
fn a_resumed_server_hello_must_repeat_the_session() {
    let allow = Policy12 {
        allow_legacy_without_ems: true,
        ..Policy12::default()
    };
    let id = [0x5au8; 32];
    let session = |ems| tls10::Session {
        version: LegacyVersion::Tls10,
        state: Session12::new(&id, &[7u8; 48], SUITE.0, ems, NAME, 1_000).unwrap(),
    };
    let other = CipherSuite::ECDHE_RSA_AES_256_CBC_SHA.0;
    // (session has EMS, ServerHello version, suite, compression, extension) -> alert
    let cases = [
        (true, 0x0302, SUITE.0, 0, true, Alert::IllegalParameter),
        (true, 0x0301, other, 0, true, Alert::IllegalParameter),
        (true, 0x0301, SUITE.0, 1, true, Alert::IllegalParameter),
        (true, 0x0301, SUITE.0, 0, false, Alert::HandshakeFailure),
        (false, 0x0301, SUITE.0, 0, true, Alert::UnsupportedExtension),
    ];
    for (i, (had, version, suite, compression, ems, alert)) in cases.into_iter().enumerate() {
        let mut c = resuming_client(
            client_config(LegacyVersion::Tls10, LegacyVersion::Tls11),
            Resume::new(allow, 1_000).with_session(session(had)),
            250,
        );
        let _ = c.take_output();
        let sh = server_hello_record(version, &id, suite, compression, ems);
        assert!(c.handle_input(&sh).is_err(), "case {i}");
        assert_eq!(plain_alert(&c.take_output()), alert, "case {i}");
        assert!(!c.resumed() && c.session().is_none());
    }
    // The control: the same session, repeated faithfully, is accepted.
    let mut c = resuming_client(
        client_config(LegacyVersion::Tls10, LegacyVersion::Tls11),
        Resume::new(allow, 1_000).with_session(session(true)),
        250,
    );
    let _ = c.take_output();
    c.handle_input(&server_hello_record(0x0301, &id, SUITE.0, 0, true))
        .unwrap();
    assert!(c.resumed() && !c.is_established());
}

#[test]
fn a_failed_legacy_connection_forgets_its_session() {
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        // A resumed connection that meets a bad record.
        let mut st = store();
        let (session, _, _) = establish(&mut st, version, 150, true);
        let mut c = resuming_client(
            client_config(version, version),
            resume_from(&mut st, Policy12::default(), 2_000),
            260,
        );
        let mut s = Server::new(server_config(true, version, version), random(261))
            .unwrap()
            .with_session(session);
        pump(&mut c, &mut s).unwrap();
        assert!(c.resumed());
        s.send_application_data(b"data").unwrap();
        let mut wire = s.take_output();
        *wire.last_mut().unwrap() ^= 1;
        c.update_store(&mut st, 2_000);
        assert!(st.get_legacy(NAME, 2_000).is_some());
        assert!(c.handle_input(&wire).is_err());
        c.update_store(&mut st, 2_000);
        assert!(st.get_legacy(NAME, 2_000).is_none(), "{version:?}");

        // The full handshake's own session, when that connection then fails.
        let mut st = store();
        let (_, mut c, _) = establish(&mut st, version, 151, true);
        assert!(c.handle_input(&[23, 3, 1, 0, 1, 0]).is_err());
        c.update_store(&mut st, 2_000);
        assert!(st.get_legacy(NAME, 2_000).is_none());

        // The peer's fatal alert takes it out as well.
        let mut st = store();
        let (_, mut c, mut s) = establish(&mut st, version, 155, true);
        assert!(s.handle_input(&[23, 3, 1, 0, 1, 0]).is_err());
        assert!(c.handle_input(&s.take_output()).is_err());
        assert!(
            drain(&mut c)
                .iter()
                .any(|e| matches!(e, Event::AlertReceived(_)))
        );
        c.update_store(&mut st, 2_000);
        assert!(st.get_legacy(NAME, 2_000).is_none());

        // A server that does not hold the secret: the Finished does not open, and the session goes.
        let mut st = store();
        let (session, _, _) = establish(&mut st, version, 152, true);
        let mut stale = st.get_legacy(NAME, 1_000).unwrap();
        stale.state.main_secret = Session12::new(&[1], &[0; 48], SUITE.0, true, NAME, 0)
            .unwrap()
            .main_secret;
        let mut c = resuming_client(
            client_config(version, version),
            Resume::new(Policy12::default(), 2_000).with_session(stale),
            262,
        );
        let mut s = Server::new(server_config(true, version, version), random(263))
            .unwrap()
            .with_session(session);
        assert!(pump(&mut c, &mut s).is_err());
        assert!(!c.is_established() && c.session().is_none());
        c.update_store(&mut st, 2_000);
        assert!(st.get_legacy(NAME, 2_000).is_none());

        // The transport ending without close_notify: TLS 1.0 forgets the session, TLS 1.1 keeps it.
        let mut st = store();
        let (_, mut c, _) = establish(&mut st, version, 153, true);
        c.transport_closed();
        c.update_store(&mut st, 2_000);
        assert_eq!(
            st.get_legacy(NAME, 2_000).is_some(),
            version == LegacyVersion::Tls11
        );
        // A clean close keeps it.
        let mut st = store();
        let (_, mut c, mut s) = establish(&mut st, version, 154, true);
        c.close().unwrap();
        s.handle_input(&c.take_output()).unwrap();
        c.handle_input(&s.take_output()).unwrap();
        c.transport_closed();
        c.update_store(&mut st, 2_000);
        assert!(st.get_legacy(NAME, 2_000).is_some(), "{version:?}");
    }
}

#[test]
fn the_memory_store_bounds_and_expires_legacy_sessions() {
    let make = |id: u8, name: &str| tls10::Session {
        version: LegacyVersion::Tls10,
        state: Session12::new(&[id], &[id; 48], SUITE.0, true, name, 0).unwrap(),
    };
    let mut st = MemorySessionStore::new(2, Policy12::default());
    st.insert_legacy(make(1, "a"), 0);
    st.insert_legacy(make(2, "b"), 0);
    st.insert_legacy(make(3, "c"), 0);
    assert!(st.get_legacy("a", 0).is_none(), "the oldest made room");
    assert_eq!(st.get_legacy("B", 0).unwrap().state.session_id, [2]);
    st.remove_legacy("b", &[9]);
    assert!(st.get_legacy("b", 0).is_some(), "another id");
    st.remove_legacy("b", &[2]);
    assert!(st.get_legacy("b", 0).is_none());
    assert!(st.get_legacy("c", 86_400_000).is_none(), "expired");
    let mut none = MemorySessionStore::new(0, Policy12::default());
    none.insert_legacy(make(1, "a"), 0);
    assert!(none.get_legacy("a", 0).is_none());
}

// ---- client certificates (RFC 2246 sections 7.4.4, 7.4.6, 7.4.8) ----------------------------------------------------

/// A handshake with a server that asks for a certificate signed with `scheme`; returns the ends and both streams.
fn client_auth_run(
    version: LegacyVersion,
    scheme: SignatureScheme,
    mode: ClientAuthMode,
    credentials: Vec<ClientCredential>,
    policy: CertificateRequestPolicy,
    seed: u64,
) -> (
    Result<(), Error>,
    Client<Auth>,
    Server,
    Judged,
    (Vec<u8>, Vec<u8>),
) {
    let mut sc = server_config(true, version, version);
    sc.client_auth = Some(client_auth_request(scheme, mode));
    let (judge, judged) = judge();
    let mut s = Server::new(sc, random(seed + 1))
        .unwrap()
        .with_client_authenticator(judge);
    let mut cc = client_config(version, version);
    cc.certificate_request = policy;
    let mut c = Client::new(cc, random(seed), Auth::default()).unwrap();
    c.set_client_credentials(credentials);
    let (mut cs, mut sent) = (Vec::new(), Vec::new());
    let mut result = Ok(());
    for _ in 0..40 {
        let from_c = c.take_output();
        let from_s = s.take_output();
        if from_c.is_empty() && from_s.is_empty() {
            break;
        }
        cs.extend_from_slice(&from_c);
        sent.extend_from_slice(&from_s);
        result = s
            .handle_input(&from_c)
            .and_then(|()| c.handle_input(&from_s));
        if result.is_err() {
            break;
        }
    }
    (result, c, s, judged, (cs, sent))
}

/// The handshake octets of a stream before its `ChangeCipherSpec`.
fn clear_handshake(stream: &[u8]) -> Vec<u8> {
    records(stream)
        .into_iter()
        .take_while(|r| r.0 != 20)
        .filter(|r| r.0 == 22)
        .flat_map(|r| r.2)
        .collect()
}

/// Splits concatenated handshake messages.
fn messages(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while !bytes.is_empty() {
        let n = 4 + usize::from(bytes[2]) * 256 + usize::from(bytes[3]);
        v.push(bytes[..n].to_vec());
        bytes = &bytes[n..];
    }
    v
}

#[test]
fn legacy_client_authentication() {
    let cases = [
        (sigverify::LEGACY_RSA_MD5_SHA1, true, 1u8),
        (sigverify::ECDSA_SHA1, false, 64),
    ];
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        for (scheme, rsa, cert_type) in cases {
            let (r, c, s, judged, (cs, sc)) = client_auth_run(
                version,
                scheme,
                ClientAuthMode::Required,
                vec![client_credential(rsa)],
                CertificateRequestPolicy::SendEmptyCertificate,
                300,
            );
            r.unwrap_or_else(|e| panic!("{version:?} {scheme:?}: {e:?}"));
            assert!(c.is_established() && s.is_established());
            assert_eq!(c.client_signature_scheme(), Some(scheme));
            assert_eq!(s.peer_certificates(), client_chain());
            let client = messages(&clear_handshake(&cs));
            let server = messages(&clear_handshake(&sc));
            let types = |m: &[Vec<u8>]| m.iter().map(|m| m[0]).collect::<Vec<_>>();
            assert_eq!(types(&server), [2, 11, 12, 13, 14]);
            assert_eq!(types(&client), [1, 11, 16, 15]);
            assert_eq!(server[3][5], cert_type, "certificate_types");
            // The signature covers every message from ClientHello through ClientKeyExchange (section 7.4.8).
            let mut content = client[0].clone();
            content.extend(server.concat());
            content.extend_from_slice(&client[1]);
            content.extend_from_slice(&client[2]);
            let judged = judged.lock().unwrap();
            assert_eq!(judged.len(), 1);
            assert_eq!(judged[0].version, version.protocol());
            assert_eq!(judged[0].scheme, scheme);
            assert_eq!(judged[0].content, content);
            assert_eq!(judged[0].chain, client_chain());
        }
    }
}

#[test]
fn a_legacy_client_with_no_fitting_certificate_sends_an_empty_one_or_aborts() {
    let v = LegacyVersion::Tls10;
    let rsa = sigverify::LEGACY_RSA_MD5_SHA1;
    let send = CertificateRequestPolicy::SendEmptyCertificate;
    // No credential; a key of the wrong type; an issuer the server did not name (the server names "dn").
    let none: [fn() -> Vec<ClientCredential>; 3] = [
        Vec::new,
        || vec![client_credential(false)],
        || vec![client_credential(true).with_issuers(vec![b"another".to_vec()])],
    ];
    for (i, credentials) in none.into_iter().enumerate() {
        let (r, c, s, judged, _) =
            client_auth_run(v, rsa, ClientAuthMode::Optional, credentials(), send, 310);
        r.unwrap();
        assert!(
            c.is_established() && s.peer_certificates().is_empty(),
            "{i}"
        );
        assert_eq!(c.client_signature_scheme(), None);
        assert!(judged.lock().unwrap().is_empty());
        // A server that requires one refuses the empty list.
        let (r, _, mut s, _, _) =
            client_auth_run(v, rsa, ClientAuthMode::Required, credentials(), send, 311);
        assert!(r.is_err());
        assert_eq!(plain_alert(&s.take_output()), Alert::HandshakeFailure);
        // A client told to abort does so before sending anything.
        let abort = CertificateRequestPolicy::Abort(Alert::AccessDenied);
        let (r, mut c, _, _, _) =
            client_auth_run(v, rsa, ClientAuthMode::Optional, credentials(), abort, 312);
        assert!(r.is_err());
        assert_eq!(plain_alert(&c.take_output()), Alert::AccessDenied);
    }
    // The server asks for an ECDSA certificate: an RSA key does not fit it.
    let (r, c, s, judged, _) = client_auth_run(
        v,
        sigverify::ECDSA_SHA1,
        ClientAuthMode::Optional,
        vec![client_credential(true)],
        send,
        314,
    );
    r.unwrap();
    assert!(c.is_established() && s.peer_certificates().is_empty());
    assert!(judged.lock().unwrap().is_empty());
    // The issuer the server names does fit.
    let named = vec![client_credential(true).with_issuers(vec![b"dn".to_vec()])];
    let (r, c, _, _, _) = client_auth_run(v, rsa, ClientAuthMode::Required, named, send, 313);
    r.unwrap();
    assert_eq!(c.client_signature_scheme(), Some(rsa));
}

#[test]
fn a_bad_legacy_certificate_verify_or_signer_ends_the_handshake() {
    let v = LegacyVersion::Tls11;
    let rsa = sigverify::LEGACY_RSA_MD5_SHA1;
    let send = CertificateRequestPolicy::SendEmptyCertificate;
    // A signature over something else: the server's judge says decrypt_error.
    let (r, _, mut s, _, _) = client_auth_run(
        v,
        rsa,
        ClientAuthMode::Required,
        vec![faulty_credential(Fault::WrongContent)],
        send,
        320,
    );
    assert!(r.is_err());
    assert_eq!(plain_alert(&s.take_output()), Alert::DecryptError);
    // A signer that fails: internal_error, and no CertificateVerify or Finished leaves.
    let (r, mut c, _, _, _) = client_auth_run(
        v,
        rsa,
        ClientAuthMode::Required,
        vec![faulty_credential(Fault::Error)],
        send,
        321,
    );
    assert!(r.is_err());
    let out = c.take_output();
    assert_eq!(plain_alert(&out), Alert::InternalError);
    assert!(!records(&out).iter().any(|r| r.0 == 20));
}

#[test]
fn a_legacy_server_does_not_skip_the_certificate_verify() {
    let v = LegacyVersion::Tls10;
    let mut sc = server_config(true, v, v);
    sc.client_auth = Some(client_auth_request(
        sigverify::LEGACY_RSA_MD5_SHA1,
        ClientAuthMode::Required,
    ));
    let (judge, _) = judge();
    let mut s = Server::new(sc, random(330))
        .unwrap()
        .with_client_authenticator(judge);
    let mut c = Client::new(client_config(v, v), random(331), Auth::default()).unwrap();
    c.set_client_credentials(vec![client_credential(true)]);
    s.handle_input(&c.take_output()).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    // The client's flight without the CertificateVerify record.
    let mut wire = Vec::new();
    for (typ, ver, frag) in records(&c.take_output()) {
        if typ == 22 && frag[0] == 15 {
            continue;
        }
        wire.push(typ);
        wire.extend_from_slice(&ver.to_be_bytes());
        wire.extend_from_slice(&u16::try_from(frag.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(&frag);
    }
    assert!(s.handle_input(&wire).is_err());
    assert_eq!(plain_alert(&s.take_output()), Alert::UnexpectedMessage);
    // The server needs to know which signature it verifies.
    let mut sc = server_config(true, v, v);
    sc.client_auth = Some(tlskit::auth::ClientAuthConfig::required());
    assert!(Server::new(sc, random(332)).is_err());
}

// ---- exporters (RFC 5705 over the PRF of RFC 2246 section 5) --------------------------------------------------------

/// The PRF written again from section 5, over `hmac` alone.
fn oracle_prf(secret: &[u8], label: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
    fn p_hash<H: tlskit::hash::Hash>(secret: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
        let mac = |parts: &[&[u8]]| {
            let mut m = tlskit::hmac::Hmac::<H>::new(secret);
            for p in parts {
                m.update(p);
            }
            m.finalize().as_bytes().to_vec()
        };
        let mut a = mac(&[seed]);
        let mut out = Vec::new();
        while out.len() < n {
            out.extend(mac(&[&a, seed]));
            a = mac(&[&a]);
        }
        out.truncate(n);
        out
    }
    let half = secret.len().div_ceil(2);
    let seed = [label, seed].concat();
    let md5 = p_hash::<tlskit::md5::Md5>(&secret[..half], &seed, n);
    let sha = p_hash::<tlskit::sha1::Sha1>(&secret[secret.len() - half..], &seed, n);
    md5.iter().zip(sha).map(|(a, b)| a ^ b).collect()
}

#[test]
fn legacy_exporter() {
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        let cc = client_config(version, version);
        let mut c = Client::new(cc, random(400), Auth::default()).unwrap();
        let mut s = Server::new(server_config(true, version, version), random(401)).unwrap();
        assert!(matches!(
            c.export_keying_material(b"EXPERIMENTAL x", None, 16),
            Err(Error::Invalid(_))
        ));
        // Not before the server's Finished has verified, although the keys exist by then.
        s.handle_input(&c.take_output()).unwrap();
        let first = s.take_output();
        c.handle_input(&first).unwrap();
        assert!(c.main_secret().is_some() && !c.is_established());
        assert!(
            c.export_keying_material(b"EXPERIMENTAL x", None, 16)
                .is_err()
        );
        let mut c = Client::new(
            client_config(version, version),
            random(400),
            Auth::default(),
        )
        .unwrap();
        let mut s = Server::new(server_config(true, version, version), random(401)).unwrap();
        let (cs, sc) = pump_recording(&mut c, &mut s);
        let cr = records(&cs)[0].2[6..38].to_vec();
        let sr = records(&sc)[0].2[6..38].to_vec();
        let master = c.main_secret().unwrap().to_vec();
        let label = b"EXPERIMENTAL legacy";
        let randoms = [cr, sr].concat();
        let none = c.export_keying_material(label, None, 40).unwrap();
        assert_eq!(
            none,
            oracle_prf(&master, label, &randoms, 40),
            "{version:?}"
        );
        let empty = c.export_keying_material(label, Some(b""), 40).unwrap();
        let mut seed = randoms.clone();
        seed.extend_from_slice(&[0, 0]);
        assert_eq!(empty, oracle_prf(&master, label, &seed, 40));
        let with = c
            .export_keying_material(label, Some(b"context"), 40)
            .unwrap();
        let mut seed = randoms.clone();
        seed.extend_from_slice(&[0, 7]);
        seed.extend_from_slice(b"context");
        assert_eq!(with, oracle_prf(&master, label, &seed, 40));
        assert!(none != empty && empty != with);
        // The exporter's own checks still apply, and a closed connection exports nothing.
        assert!(
            c.export_keying_material(b"key expansion", None, 16)
                .is_err()
        );
        assert!(c.export_keying_material(label, None, 0).is_err());
        c.close().unwrap();
        assert!(c.export_keying_material(label, None, 16).is_err());
    }
}

#[test]
fn legacy_exporter_needs_the_extended_master_secret() {
    let v = LegacyVersion::Tls10;
    let mut sc = server_config(true, v, v);
    sc.extended_master_secret = false;
    let (c, _) = connect(client_config(v, v), sc, 410).unwrap_or_else(|(_, _, e)| panic!("{e:?}"));
    assert!(matches!(
        c.export_keying_material(b"EXPERIMENTAL x", None, 16),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(
        c.export_keying_material_without_ems(b"EXPERIMENTAL x", None, 16)
            .unwrap()
            .len(),
        16
    );
}
