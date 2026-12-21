//! Scripted server side of TLS 1.2 resumption for `tests/resume.rs` and `tests/tls12_resume.rs`.
//!
//! Built on `tls12_support` (full handshake, independent `P_hash`); everything the abbreviated handshake needs is
//! derived here from the stored main secret with that independent PRF, never with the crate's `prf` module.
#![allow(dead_code)]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect,
    clippy::many_single_char_names
)]

use crate::tls12_support::*;
use tlskit::Error;
use tlskit::tls12::{Config, Handshake, Output, Resume12, TrafficKeys};
use tlskit::tls12_msg::CipherSuite;

pub const NAME: &str = "example.test";
pub const SESSION_TICKET: u16 = 35;
pub const NEW_SESSION_TICKET: u8 = 4;

pub fn cfg(suite: u16) -> Config {
    Config {
        server_name: Some(NAME.into()),
        cipher_suites: vec![CipherSuite(suite)],
        ..Config::default()
    }
}

/// A configuration that tolerates a server without the extended main secret when `ems` is false.
pub fn cfg_ems(suite: u16, ems: bool) -> Config {
    let mut c = cfg(suite);
    c.require_extended_master_secret = ems;
    c
}

pub struct Hello {
    pub random: [u8; 32],
    pub sid: Vec<u8>,
    pub suites: Vec<u16>,
    pub exts: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    pub fn ext(&self, t: u16) -> Option<&Vec<u8>> {
        self.exts.iter().find(|(x, _)| *x == t).map(|(_, d)| d)
    }
}

pub fn parse_hello(ch: &[u8]) -> Hello {
    let (t, b) = split(ch);
    assert_eq!(t, CLIENT_HELLO);
    let random: [u8; 32] = b[2..34].try_into().unwrap();
    let sl = usize::from(b[34]);
    let sid = b[35..35 + sl].to_vec();
    let mut i = 35 + sl;
    let n = usize::from(u16::from_be_bytes([b[i], b[i + 1]]));
    i += 2;
    let suites = b[i..i + n]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    i += n;
    i += 1 + usize::from(b[i]);
    let en = usize::from(u16::from_be_bytes([b[i], b[i + 1]]));
    i += 2;
    assert_eq!(b.len(), i + en);
    let mut exts = Vec::new();
    let e = &b[i..];
    let mut j = 0;
    while j < e.len() {
        let t = u16::from_be_bytes([e[j], e[j + 1]]);
        let l = usize::from(u16::from_be_bytes([e[j + 2], e[j + 3]]));
        exts.push((t, e[j + 4..j + 4 + l].to_vec()));
        j += 4 + l;
    }
    Hello {
        random,
        sid,
        suites,
        exts,
    }
}

/// What the scripted server remembers of a session.
#[derive(Clone, Debug)]
pub struct Saved {
    pub master: Vec<u8>,
    pub suite: u16,
    pub ems: bool,
    pub sid: Vec<u8>,
}

pub struct KeyBlock {
    pub client: (Vec<u8>, Vec<u8>),
    pub server: (Vec<u8>, Vec<u8>),
}

pub fn key_block(
    suite: u16,
    master: &[u8],
    client_random: &[u8],
    server_random: &[u8],
) -> KeyBlock {
    let (k, v) = suite_lens(suite);
    let seed = [server_random, client_random].concat();
    let kb = tls_prf(
        suite_sha384(suite),
        master,
        b"key expansion",
        &seed,
        2 * k + 2 * v,
    );
    KeyBlock {
        client: (kb[..k].to_vec(), kb[2 * k..2 * k + v].to_vec()),
        server: (kb[k..2 * k].to_vec(), kb[2 * k + v..].to_vec()),
    }
}

pub fn new_session_ticket(hint: u32, ticket: &[u8]) -> Vec<u8> {
    let mut b = hint.to_be_bytes().to_vec();
    b.extend_from_slice(&vec16(ticket));
    hs(NEW_SESSION_TICKET, &b)
}

pub struct FullOpts {
    pub sid: Vec<u8>,
    /// Issue a ticket: the empty `session_ticket` extension in the ServerHello and a NewSessionTicket.
    pub ticket: Option<(Vec<u8>, u32)>,
    pub ems: bool,
    pub server_random: [u8; 32],
}

impl Default for FullOpts {
    fn default() -> Self {
        Self {
            sid: vec![0xaa; 32],
            ticket: None,
            ems: true,
            server_random: core::array::from_fn(|i| 0xa0u8.wrapping_add(i as u8)),
        }
    }
}

pub struct Conn {
    pub hs: Handshake,
    pub server: Server,
    pub ch: Vec<u8>,
    pub saved: Saved,
}

/// A full handshake (the ClientHello may carry an offer that this server ignores). Panics on failure.
pub fn full(suite: u16, group: u16, resume: Resume12, seed: u64, o: FullOpts) -> Conn {
    let (hs, ch) = Handshake::new_resuming(cfg_ems(suite, o.ems), random(seed), resume).unwrap();
    full_from(hs, ch, suite, group, o).unwrap()
}

/// As `full`, with the engine already started; errors of the engine are returned.
pub fn full_from(
    mut hs: Handshake,
    ch: Vec<u8>,
    suite: u16,
    group: u16,
    o: FullOpts,
) -> Result<Conn, Error> {
    let mut server = Server::new(suite, group);
    server.ems = o.ems;
    server.random = o.server_random;
    server.read_client_hello(&ch);
    let mut sh = server.default_sh();
    sh.sid = o.sid.clone();
    if o.ticket.is_some() {
        sh.exts.as_mut().unwrap().push((SESSION_TICKET, vec![]));
    }
    let parts = vec![
        encode_sh(&sh),
        encode_certificate(&chain()),
        server.default_ske(),
        hs_msg(SERVER_HELLO_DONE),
    ];
    for p in &parts {
        server.record(p);
    }
    let mut auth = TestAuth::default();
    let outs = deliver(&mut hs, &parts, &mut auth)?;
    let msgs: Vec<Vec<u8>> = outs
        .into_iter()
        .filter_map(|o| match o {
            Output::Handshake(m) => Some(m),
            _ => None,
        })
        .collect();
    let n = msgs.len();
    server.client_keys(&msgs[..n - 1]).unwrap();
    let sha384 = server.sha384();
    let (_, fin_body) = split(&msgs[n - 1]);
    let want = tls_prf(
        sha384,
        &server.master,
        b"client finished",
        &hash_by(sha384, &server.transcript),
        12,
    );
    assert_eq!(fin_body, want, "client Finished");
    server.record(&msgs[n - 1]);
    if let Some((t, hint)) = &o.ticket {
        let nst = new_session_ticket(*hint, t);
        server.record(&nst);
        assert!(hs.handle_handshake(&nst, &mut auth)?.is_empty());
    }
    let verify = tls_prf(
        sha384,
        &server.master,
        b"server finished",
        &hash_by(sha384, &server.transcript),
        12,
    );
    let sfin = hs_msg_body(FINISHED, &verify);
    hs.handle_change_cipher_spec(&[1])?;
    let done = hs.handle_handshake(&sfin, &mut auth)?;
    assert!(matches!(done.as_slice(), [Output::Established]));
    let saved = Saved {
        master: server.master.clone(),
        suite,
        ems: o.ems,
        sid: o.sid,
    };
    Ok(Conn {
        hs,
        server,
        ch,
        saved,
    })
}

fn hs_msg(t: u8) -> Vec<u8> {
    hs(t, &[])
}

fn hs_msg_body(t: u8, b: &[u8]) -> Vec<u8> {
    hs(t, b)
}

pub struct ResumeOpts {
    pub server_random: [u8; 32],
    /// Extended main secret extension in the ServerHello.
    pub ems: bool,
    /// Suite in the ServerHello (default: the session's).
    pub suite: Option<u16>,
    /// Issue (renew) a ticket: the extension in the ServerHello and a NewSessionTicket.
    pub renew: Option<(Vec<u8>, u32)>,
    /// The empty `session_ticket` extension in the ServerHello (without a NewSessionTicket unless `renew` or
    /// `nst_raw` says so).
    pub ticket_ext: bool,
    /// A NewSessionTicket with exactly this body.
    pub nst_raw: Option<Vec<u8>>,
    /// Send the NewSessionTicket twice.
    pub nst_twice: bool,
    /// Corrupt the server Finished.
    pub bad_finished: bool,
    /// The compression method of the ServerHello.
    pub compression: u8,
}

impl ResumeOpts {
    pub fn new(saved: &Saved) -> Self {
        Self {
            server_random: core::array::from_fn(|i| 0xd0u8.wrapping_add(i as u8)),
            ems: saved.ems,
            suite: None,
            renew: None,
            ticket_ext: false,
            nst_raw: None,
            nst_twice: false,
            bad_finished: false,
            compression: 0,
        }
    }
}

pub struct Done {
    pub shape: Vec<&'static str>,
    pub read_keys: TrafficKeys,
    pub write_keys: TrafficKeys,
    pub client_finished: Vec<u8>,
    pub expected_finished: Vec<u8>,
    pub kb: KeyBlock,
    pub client_random: [u8; 32],
    pub server_random: [u8; 32],
}

/// The server's abbreviated flight (RFC 5246 section 7.3 figure 2) delivered to `hs`; stops at the first error.
pub fn drive_resume(
    hs: &mut Handshake,
    ch: &[u8],
    saved: &Saved,
    o: &ResumeOpts,
) -> Result<Done, Error> {
    let hello = parse_hello(ch);
    let suite = o.suite.unwrap_or(saved.suite);
    let sha384 = suite_sha384(saved.suite);
    let mut exts = vec![(0xff01, vec![0])];
    if o.ems {
        exts.push((0x0017, vec![]));
    }
    if o.renew.is_some() || o.ticket_ext {
        exts.push((SESSION_TICKET, vec![]));
    }
    let sh = Sh {
        version: 0x0303,
        random: o.server_random,
        sid: hello.sid.clone(),
        suite,
        comp: o.compression,
        exts: Some(exts),
    };
    let mut transcript = ch.to_vec();
    let mut auth = TestAuth::default();
    let sh_msg = encode_sh(&sh);
    transcript.extend_from_slice(&sh_msg);
    assert!(hs.handle_handshake(&sh_msg, &mut auth)?.is_empty());
    let nst = o
        .renew
        .as_ref()
        .map(|(t, h)| new_session_ticket(*h, t))
        .or_else(|| {
            o.nst_raw
                .as_ref()
                .map(|b| hs_msg_body(NEW_SESSION_TICKET, b))
        });
    if let Some(nst) = &nst {
        for _ in 0..(1 + usize::from(o.nst_twice)) {
            transcript.extend_from_slice(nst);
            assert!(hs.handle_handshake(nst, &mut auth)?.is_empty());
        }
    }
    let mut r = hs.handle_change_cipher_spec(&[1])?;
    assert_eq!(r.len(), 1);
    let Output::ReadKeys(read_keys) = r.remove(0) else {
        panic!("expected ReadKeys")
    };
    let sverify = tls_prf(
        sha384,
        &saved.master,
        b"server finished",
        &hash_by(sha384, &transcript),
        12,
    );
    let mut sfin = hs_msg_body(FINISHED, &sverify);
    transcript.extend_from_slice(&sfin);
    if o.bad_finished {
        sfin[4] ^= 1;
    }
    let expected_finished = tls_prf(
        sha384,
        &saved.master,
        b"client finished",
        &hash_by(sha384, &transcript),
        12,
    );
    let outs = hs.handle_handshake(&sfin, &mut auth)?;
    let mut shape = Vec::new();
    let mut write_keys = None;
    let mut client_finished = Vec::new();
    for out in outs {
        match out {
            Output::ChangeCipherSpec => shape.push("ccs"),
            Output::WriteKeys(k) => {
                shape.push("write_keys");
                write_keys = Some(k);
            }
            Output::Handshake(m) => {
                shape.push("handshake");
                client_finished = m;
            }
            Output::Established => shape.push("established"),
            other => panic!("unexpected {other:?}"),
        }
    }
    let kb = key_block(saved.suite, &saved.master, &hello.random, &o.server_random);
    Ok(Done {
        shape,
        read_keys,
        write_keys: write_keys.expect("write keys"),
        client_finished,
        expected_finished,
        kb,
        client_random: hello.random,
        server_random: o.server_random,
    })
}

/// The reference exporter of RFC 5705 over the independent PRF.
pub fn reference_export(
    sha384: bool,
    master: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    label: &[u8],
    context: Option<&[u8]>,
    len: usize,
) -> Vec<u8> {
    let mut seed = [client_random, server_random].concat();
    if let Some(c) = context {
        seed.extend_from_slice(&u16::try_from(c.len()).unwrap().to_be_bytes());
        seed.extend_from_slice(c);
    }
    tls_prf(sha384, master, label, &seed, len)
}
