//! `tlskit dtls connect` and `tlskit dtls listen`: the DTLS 1.2 client and test-peer server over UDP.

use std::io::IsTerminal;
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use tlskit::dtls::{self, Config as DtlsConfig};
use tlskit::dtls_server::{Config as DtlsServerConfig, Server as DtlsServer};
use tlskit::tls12::Config as Config12;
use tlskit::tls12_msg::{CipherSuite as Suite12, NamedGroup as Group12};
use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::DatagramEngine;
use tlskit_io::udp::UdpDriver;
use tlskit_io::{DriveError, random};

use crate::args::{Args, Flag, Spec};
use crate::certs;
use crate::common::{
    Failure, chain_json, classify, ems, groups, result_json, sigalgs, split_host_port, suites,
    timeout_secs, trust_flags, trust_mode,
};
use crate::json::Json;
use crate::names;
use crate::out::{Out, exit};
use crate::trust::{CliAuth, Signature, Trust};

const DEFAULT_MTU: u64 = 1200;

/// The `--help` of `dtls connect`.
#[must_use]
pub fn connect_spec() -> Spec {
    let mut flags = vec![
        Flag {
            name: "sni",
            value: Some("NAME"),
            help: "server name to send and to show (default: HOST)",
        },
        Flag {
            name: "suites",
            value: Some("a,b"),
            help: "TLS 1.2 cipher suites by name or 0xNNNN",
        },
        Flag {
            name: "groups",
            value: Some("a,b"),
            help: "groups: x25519, secp256r1, secp384r1",
        },
        Flag {
            name: "sigalgs",
            value: Some("a,b"),
            help: "signature schemes to offer, by name (as for `connect --sigalgs`)",
        },
        Flag {
            name: "ems",
            value: Some("required|offered|off"),
            help: "extended main secret policy (default required)",
        },
        Flag {
            name: "mtu",
            value: Some("BYTES"),
            help: "largest datagram payload (default 1200; handshake messages are fragmented to fit)",
        },
        Flag {
            name: "timeout",
            value: Some("SECONDS"),
            help: "limit for the handshake and for waiting for data (default 10)",
        },
        Flag {
            name: "send",
            value: Some("TEXT"),
            help: "send TEXT as one datagram after the handshake (default: stdin when not a terminal)",
        },
        Flag {
            name: "send-file",
            value: Some("PATH"),
            help: "send a file, split into datagrams",
        },
        Flag {
            name: "no-wait",
            value: None,
            help: "do not wait for a reply",
        },
        Flag {
            name: "idle",
            value: Some("MS"),
            help: "stop waiting for more data after MS milliseconds (default 1000)",
        },
        Flag {
            name: "json",
            value: None,
            help: "JSON lines on stdout",
        },
        Flag {
            name: "quiet",
            value: None,
            help: "no handshake report",
        },
    ];
    flags.extend(trust_flags());
    Spec {
        name: "dtls connect",
        summary: "DTLS 1.2 client over UDP (the engine retransmits and fragments by itself).\nTrust and exit codes are those of `tlskit connect`.",
        positionals: &["HOST:PORT"],
        flags,
    }
}

/// The `--help` of `dtls listen`.
#[must_use]
pub fn listen_spec() -> Spec {
    Spec {
        name: "dtls listen",
        summary: "DTLS 1.2 test-peer server (LAB USE ONLY). Serves one association (the first datagram's sender), echoes or answers --reply, then exits.",
        positionals: &["PORT"],
        flags: vec![
            Flag {
                name: "cert",
                value: Some("PEM"),
                help: "certificate chain, leaf first - required",
            },
            Flag {
                name: "key",
                value: Some("PEM"),
                help: "private key of the leaf (PKCS#8, PKCS#1 or SEC1 PEM file, unencrypted) - required",
            },
            Flag {
                name: "bind",
                value: Some("ADDR"),
                help: "address to bind (default 127.0.0.1)",
            },
            Flag {
                name: "mtu",
                value: Some("BYTES"),
                help: "largest datagram payload (default 1200)",
            },
            Flag {
                name: "reply",
                value: Some("TEXT"),
                help: "answer the first datagram with TEXT (default: echo)",
            },
            Flag {
                name: "timeout",
                value: Some("SECONDS"),
                help: "handshake and idle limit (default 10)",
            },
            Flag {
                name: "json",
                value: None,
                help: "JSON lines on stdout",
            },
            Flag {
                name: "quiet",
                value: None,
                help: "no report",
            },
        ],
    }
}

fn mtu(args: &Args) -> Result<usize, String> {
    let n = args.number("mtu").map_err(|e| e.0)?.unwrap_or(DEFAULT_MTU);
    if !(tlskit::dtls::MIN_PMTU as u64..=65_000).contains(&n) {
        return Err(format!(
            "--mtu must be between {} and 65000",
            tlskit::dtls::MIN_PMTU
        ));
    }
    Ok(usize::try_from(n).unwrap_or(1200))
}

/// Runs `dtls connect`.
#[must_use]
pub fn run_connect(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    let mut extra = Vec::new();
    let f = connect_inner(args, &out, &mut extra).err();
    if let Some(f) = &f {
        out.error(&f.message);
    }
    out.event(&result_json(f.as_ref(), extra));
    f.map_or(exit::OK, |f| f.code)
}

fn payload(args: &Args) -> Result<Vec<u8>, Failure> {
    if let Some(t) = args.value("send") {
        return Ok(t.as_bytes().to_vec());
    }
    if let Some(p) = args.value("send-file") {
        let file =
            std::fs::File::open(p).map_err(|e| Failure::usage(format!("--send-file {p}: {e}")))?;
        return crate::connect::read_capped(
            file,
            crate::connect::MAX_SEND,
            &format!("--send-file {p}"),
        )
        .map_err(Failure::usage);
    }
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Ok(Vec::new());
    }
    crate::connect::read_capped(stdin.lock(), crate::connect::MAX_SEND, "stdin")
        .map_err(Failure::usage)
}

fn connect_inner(
    args: &Args,
    out: &Out,
    extra: &mut Vec<(&'static str, Json)>,
) -> Result<(), Failure> {
    let (host, port) = split_host_port(&args.positionals[0]).map_err(Failure::usage)?;
    let trust = trust_mode(args).map_err(Failure::usage)?;
    let timeout = Duration::from_secs(timeout_secs(args).map_err(Failure::usage)?);
    let idle = Duration::from_millis(
        args.number("idle")
            .map_err(|e| Failure::usage(e.0))?
            .unwrap_or(1000),
    );
    let pmtu = mtu(args).map_err(Failure::usage)?;
    let mut tls = Config12 {
        server_name: Some(args.value("sni").unwrap_or(&host).to_owned()),
        require_extended_master_secret: ems(args).map_err(Failure::usage)?
            == tlskit::tls::ExtendedMainSecret::Required,
        ..Config12::default()
    };
    if let Some(s) = suites(args).map_err(Failure::usage)? {
        tls.cipher_suites = s.into_iter().map(Suite12).collect();
    }
    if let Some(g) = groups(args).map_err(Failure::usage)? {
        tls.groups = g.into_iter().map(Group12).collect();
    }
    if let Some(s) = sigalgs(args).map_err(Failure::usage)? {
        tls.signature_schemes = s.into_iter().map(tlskit::auth::SignatureScheme).collect();
    }
    let data = payload(args)?;
    if trust == Trust::Insecure {
        out.warn("--insecure: the server's certificate chain is NOT validated. Anyone on the path can impersonate this server. Pin it with --pin for a real check.");
    }
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| Failure::io(format!("cannot resolve {host}: {e}")))?
        .next()
        .ok_or_else(|| Failure::io(format!("{host} has no address")))?;
    let local = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(local).map_err(|e| Failure::io(format!("bind: {e}")))?;
    socket
        .connect(addr)
        .map_err(|e| Failure::io(format!("connect {addr}: {e}")))?;
    extra.push(("peer", Json::str(addr.to_string())));
    let clock = MonotonicClock::new();
    let (auth, rec) = CliAuth::new(trust.clone());
    let (rng, failure) = random::fail_closed();
    let cfg = DtlsConfig {
        tls,
        pmtu,
        ..DtlsConfig::default()
    };
    let client = dtls::Client::new(cfg, Box::new(rng), auth, clock.now_ms())
        .map_err(|e| Failure::usage(format!("the DTLS offer is refused: {e:?}")))?;
    let mut d = UdpDriver::new(client, socket, clock).map_err(|e| Failure::io(e.to_string()))?;
    out.info(&format!(
        "tlskit dtls connect {}  (peer {addr}, mtu {pmtu})",
        args.positionals[0]
    ));
    let t = Instant::now();
    if let Err(e) = d.handshake(timeout) {
        print_failed_chain(out, &rec.borrow());
        return Err(classify(&e, &rec.borrow(), true));
    }
    if failure.has_failed() {
        return Err(Failure::io("the operating-system random source failed"));
    }
    let hs_ms = t.elapsed().as_secs_f64() * 1000.0;
    let rec_b = rec.borrow().clone();
    let suite = d.engine().cipher_suite().map(|s| s.0);
    out.info(&format!("  handshake    {hs_ms:.1} ms"));
    out.info("  version      DTLS 1.2");
    out.info(&format!(
        "  suite        {}",
        suite.map_or_else(|| "?".into(), names::suite)
    ));
    out.info(&format!(
        "  signature    {}",
        rec_b.scheme.map_or_else(
            || "none".into(),
            |s| match &rec_b.signature {
                Signature::Verified =>
                    format!("{} (verified under the leaf key)", names::scheme(s)),
                Signature::Unchecked(w) => format!("{} (NOT verified: {w})", names::scheme(s)),
                _ => names::scheme(s),
            }
        )
    ));
    out.info(&format!(
        "  trust        {}",
        match trust {
            Trust::Pins(_) => "pinned (the leaf matches a pin)",
            Trust::Insecure => "INSECURE: chain not validated",
            Trust::Refuse => "refused",
        }
    ));
    out.info("  certificate chain (display only, never a trust decision):");
    for (i, der) in rec_b.chain.iter().enumerate() {
        out.info(&format!("    [{i}]"));
        for l in certs::describe(der).lines() {
            out.info(&format!("        {l}"));
        }
        if trust == Trust::Insecure {
            out.always(&format!(
                "WARNING: [{i}] sha256:{}",
                names::hex(&certs::describe(der).sha256)
            ));
        }
    }
    let trust_json = match trust {
        Trust::Pins(_) => "pinned",
        Trust::Insecure => "insecure",
        Trust::Refuse => "refused",
    };
    out.event(&Json::obj(vec![
        ("event", Json::str("handshake")),
        ("version", Json::str("DTLS 1.2")),
        ("suite", Json::opt_str(suite.map(names::suite))),
        (
            "signature_scheme",
            Json::opt_str(rec_b.scheme.map(names::scheme)),
        ),
        ("trust", Json::str(trust_json)),
        ("mtu", Json::UInt(pmtu as u64)),
        ("handshake_ms", Json::UInt(hs_ms as u64)),
        ("chain", chain_json(&rec_b.chain)),
    ]));
    extra.push(("version", Json::str("DTLS 1.2")));
    extra.push(("suite", Json::opt_str(suite.map(names::suite))));
    extra.push(("trust", Json::str(trust_json)));
    let fail = |e: &DriveError| classify(e, &rec.borrow(), false);
    let chunk = pmtu.saturating_sub(100).clamp(64, 16_000);
    let mut sent = 0u64;
    for c in data.chunks(chunk) {
        d.send(c).map_err(|e| fail(&e))?;
        sent += c.len() as u64;
    }
    let mut received = 0u64;
    if !args.flag("no-wait") {
        loop {
            let t = if received == 0 && sent > 0 {
                timeout
            } else {
                idle
            };
            match d.recv(t) {
                Ok(Some(b)) => {
                    received += b.len() as u64;
                    out.data(&b);
                }
                Ok(None) => break,
                Err(DriveError::Timeout) if received > 0 || sent == 0 => break,
                Err(e) => return Err(fail(&e)),
            }
        }
    }
    let _ = d.close();
    out.event(&Json::obj(vec![
        ("event", Json::str("data_sent")),
        ("bytes", Json::UInt(sent)),
    ]));
    out.event(&Json::obj(vec![
        ("event", Json::str("data_received")),
        ("bytes", Json::UInt(received)),
    ]));
    extra.push(("bytes_sent", Json::UInt(sent)));
    extra.push(("bytes_received", Json::UInt(received)));
    Ok(())
}

fn print_failed_chain(out: &Out, rec: &crate::trust::AuthRecord) {
    if rec.chain.is_empty() {
        return;
    }
    out.info("certificate chain the server sent (display only, not validated):");
    for (i, der) in rec.chain.iter().enumerate() {
        out.info(&format!("  [{i}]"));
        for l in certs::describe(der).lines() {
            out.info(&format!("      {l}"));
        }
    }
    if rec.trust_failure.is_some() {
        let leaf = certs::describe(&rec.chain[0]);
        out.info("to trust this server, pin it:");
        out.info(&format!("  --pin {}", leaf.pin()));
    }
    out.event(&Json::obj(vec![
        ("event", Json::str("chain")),
        ("chain", chain_json(&rec.chain)),
    ]));
}

/// Runs `dtls listen`.
#[must_use]
pub fn run_listen(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    match listen_inner(args, &out) {
        Ok(()) => exit::OK,
        Err((code, m)) => {
            out.error(&m);
            out.event(&Json::obj(vec![
                ("event", Json::str("result")),
                ("outcome", Json::str("error")),
                ("exit_code", Json::UInt(code as u64)),
                ("error", Json::str(m)),
            ]));
            code
        }
    }
}

fn listen_inner(args: &Args, out: &Out) -> Result<(), (i32, String)> {
    let usage = |m: String| (exit::USAGE, m);
    let port: u16 = args.positionals[0]
        .parse()
        .map_err(|_| usage("PORT is not a port number".into()))?;
    let cert_path = args
        .value("cert")
        .ok_or_else(|| usage("--cert is required".into()))?;
    let key_path = args
        .value("key")
        .ok_or_else(|| usage("--key is required".into()))?;
    let chain = certs::load_chain(
        &std::fs::read_to_string(cert_path).map_err(|e| usage(format!("--cert: {e}")))?,
    )
    .map_err(usage)?;
    let key = certs::load_private_key(
        &std::fs::read_to_string(key_path).map_err(|e| usage(format!("--key: {e}")))?,
    )
    .map_err(usage)?;
    let pmtu = mtu(args).map_err(usage)?;
    let timeout = Duration::from_secs(timeout_secs(args).map_err(usage)?);
    let bind = args.value("bind").unwrap_or("127.0.0.1");
    let socket = UdpSocket::bind((bind, port))
        .map_err(|e| (exit::IO, format!("cannot bind {bind}:{port}: {e}")))?;
    let local = socket.local_addr().map_err(|e| (exit::IO, e.to_string()))?;
    out.always(&format!(
        "listening on {local}  (UDP, test peer, not hardened: lab use only)"
    ));
    out.event(&Json::obj(vec![
        ("event", Json::str("listening")),
        ("address", Json::str(local.to_string())),
    ]));
    socket
        .set_read_timeout(None)
        .map_err(|e| (exit::IO, e.to_string()))?;
    let mut buf = vec![0u8; 65_536];
    let (n, peer) = socket
        .recv_from(&mut buf)
        .map_err(|e| (exit::IO, format!("receive: {e}")))?;
    socket
        .connect(peer)
        .map_err(|e| (exit::IO, format!("connect {peer}: {e}")))?;
    let mut secret = [0u8; 32];
    tlskit_io::os::fill_random(&mut secret).map_err(|e| (exit::IO, format!("{e}")))?;
    let tls = ServerConfig12::new(vec![Credential::ecdhe(
        chain,
        certs::server_signer12(key).map_err(usage)?,
    )]);
    let mut cfg = DtlsServerConfig::new(tls, peer.to_string().into_bytes(), secret);
    cfg.pmtu = pmtu;
    let clock = MonotonicClock::new();
    let mut engine = DtlsServer::new(cfg, Box::new(random::fail_closed().0))
        .map_err(|e| (exit::FAILURE, format!("{e:?}")))?;
    let first = DatagramEngine::handle_datagram(&mut engine, clock.now_ms(), &buf[..n]);
    let mut d = UdpDriver::new(engine, socket, clock).map_err(|e| (exit::IO, e.to_string()))?;
    if let Err(e) = first {
        return Err((exit::FAILURE, format!("first datagram refused: {e:?}")));
    }
    d.handshake(timeout)
        .map_err(|e| (exit::FAILURE, format!("handshake failed: {e}")))?;
    out.info(&format!("  {peer}: handshake complete"));
    out.event(&Json::obj(vec![
        ("event", Json::str("handshake")),
        ("peer", Json::str(peer.to_string())),
    ]));
    let reply = args.value("reply").map(|r| r.as_bytes().to_vec());
    loop {
        match d.recv(timeout) {
            Ok(Some(data)) => {
                let answer = reply.clone().unwrap_or(data);
                d.send(&answer)
                    .map_err(|e| (exit::FAILURE, e.to_string()))?;
                if reply.is_some() {
                    let _ = d.close();
                    return Ok(());
                }
            }
            Ok(None) => return Ok(()),
            Err(DriveError::Timeout) => return Ok(()),
            Err(e) => return Err((exit::FAILURE, e.to_string())),
        }
    }
}
