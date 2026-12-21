//! `tlskit probe HOST:PORT`: which versions, cipher suites, groups and signature schemes a server accepts. One
//! handshake attempt per candidate (the client offers only that candidate), each with its own timeout, one at a time by
//! default. Probing validates nothing about the certificate: it only asks what the server will negotiate.

use std::collections::VecDeque;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use tlskit::tls::{self, ExtendedMainSecret, ProtocolVersion};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::tcp::TcpDriver;
use tlskit_io::{DriveError, random};

use crate::args::{Args, Flag, Spec};
use crate::common::{ClientSettings, split_host_port};
use crate::json::Json;
use crate::names;
use crate::out::{Out, exit};
use crate::trust::AcceptAny;

/// The `--help` of `probe`.
#[must_use]
pub fn spec() -> Spec {
    Spec {
        name: "probe",
        summary: "Report which protocol versions, cipher suites, groups and signature schemes a server accepts, by one handshake attempt per candidate.\nNo certificate is validated (probing asks what the server negotiates, not whether to trust it).\nExit codes: 0 if some handshake succeeded, 1 if none did, 4 if the server cannot be reached, 2 usage.",
        positionals: &["HOST:PORT"],
        flags: vec![
            Flag {
                name: "sni",
                value: Some("NAME"),
                help: "server name to send (default: HOST, not sent for an IP literal)",
            },
            Flag {
                name: "timeout",
                value: Some("SECONDS"),
                help: "limit for each attempt (default 5)",
            },
            Flag {
                name: "concurrency",
                value: Some("N"),
                help: "attempts in flight at once (default 1, at most 16)",
            },
            Flag {
                name: "legacy-tls",
                value: None,
                help: "ALSO probe TLS 1.1 and TLS 1.0 (RFC 8996: MUST NOT be used; for finding out whether an old peer still speaks them)",
            },
            Flag {
                name: "json",
                value: None,
                help: "one JSON line per candidate and a final summary on stdout",
            },
            Flag {
                name: "quiet",
                value: None,
                help: "no table (with --json the lines are still printed)",
            },
        ],
    }
}

#[derive(Clone, Debug)]
struct Candidate {
    category: &'static str,
    name: String,
    version: ProtocolVersion,
    suites: Vec<u16>,
    groups: Vec<u16>,
    sigalgs: Vec<u16>,
    /// Send `status_request` and report whether an OCSP response came back (category `status`).
    ocsp: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Accepted,
    /// The handshake completed and the server stapled an OCSP response of this many octets (not validated).
    Stapled(usize),
    Rejected(String),
    Failed(String),
    Timeout,
}

impl Outcome {
    fn text(&self) -> String {
        match self {
            Self::Accepted => "accepted".to_owned(),
            Self::Stapled(n) => format!("stapled ({n} octets, not validated)"),
            Self::Rejected(a) => format!("rejected ({a})"),
            Self::Failed(m) => format!("failed ({m})"),
            Self::Timeout => "no answer (timeout)".to_owned(),
        }
    }
    fn word(&self) -> &'static str {
        match self {
            Self::Accepted | Self::Stapled(_) => "accepted",
            Self::Rejected(_) => "rejected",
            Self::Failed(_) => "failed",
            Self::Timeout => "timeout",
        }
    }
}

fn vname(v: ProtocolVersion) -> &'static str {
    match v {
        ProtocolVersion::Tls10 => "TLS 1.0",
        ProtocolVersion::Tls11 => "TLS 1.1",
        ProtocolVersion::Tls12 => "TLS 1.2",
        ProtocolVersion::Tls13 => "TLS 1.3",
    }
}

/// The groups probed for TLS 1.2 (and for TLS 1.3, which adds the finite-field groups of RFC 7919).
const GROUPS: [u16; 4] = [0x001d, 0x0017, 0x0018, 0x0019];
const GROUPS_FFDHE: [u16; 5] = [0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
/// The ML-KEM groups (TLS 1.3 only): the pure ones of draft-ietf-tls-mlkem and the hybrids of RFC 10024.
const GROUPS_MLKEM: [u16; 6] = [0x0200, 0x0201, 0x0202, 0x11ec, 0x11eb, 0x11ed];
/// What the legacy engine can offer (it has no secp521r1).
const GROUPS_LEGACY: [u16; 3] = [0x001d, 0x0017, 0x0018];
/// The AES-CBC-SHA ECDHE suites of TLS 1.0 and 1.1.
const SUITES_LEGACY: [u16; 4] = [0xc009, 0xc00a, 0xc013, 0xc014];
/// The signature schemes probed: the ECDSA schemes (with `ecdsa_secp521r1_sha512`), `rsa_pss_rsae_*` and the three
/// `rsa_pss_pss_*` schemes of an `id-RSASSA-PSS` key; TLS 1.2 adds the PKCS#1 v1.5 schemes.
const SIGS_13: [u16; 9] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b,
];
const SIGS_12: [u16; 12] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601,
];
const SUITES_13: [u16; 3] = [0x1301, 0x1302, 0x1303];
const SUITES_12: [u16; 6] = [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9];

fn attempt(addr: std::net::SocketAddr, sni: &str, c: &Candidate, timeout: Duration) -> Outcome {
    let settings = ClientSettings {
        server_name: sni.to_owned(),
        alpn: Vec::new(),
        floor: c.version,
        ceiling: c.version,
        suites: c.suites.clone(),
        groups: c.groups.clone(),
        sigalgs: c.sigalgs.clone(),
        ems: ExtendedMainSecret::OfferedAndTolerated,
        record_versions: tlskit::record::RecordVersionPolicy::Lenient,
        post_handshake_auth: false,
        legacy_floor: matches!(c.version, ProtocolVersion::Tls10 | ProtocolVersion::Tls11)
            .then_some(c.version),
        fallback_scsv: false,
        ocsp: c.ocsp,
        cnsa2: false,
        external_psk: None,
    };
    let config = match settings.config() {
        Ok(c) => c,
        Err(e) => return Outcome::Failed(e),
    };
    let stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return Outcome::Failed(format!("connect: {e}")),
    };
    let (auth, rec) = AcceptAny::new();
    let mut client = match tls::Client::new(config, random::boxed(), auth) {
        Ok(c) => c,
        Err(e) => return Outcome::Failed(format!("{e:?}")),
    };
    let flight = client.take_output();
    {
        use std::io::Write;
        let mut s = &stream;
        if let Err(e) = s.write_all(&flight) {
            return Outcome::Failed(format!("send: {e}"));
        }
    }
    let mut d = match TcpDriver::new(client, stream, MonotonicClock::new()) {
        Ok(d) => d,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    match d.handshake(timeout) {
        Ok(()) => {
            let _ = d.close();
            if c.ocsp {
                // The Authenticator was told of every stapled response before the handshake completed.
                return match rec.borrow().ocsp.first() {
                    Some((_, n)) => Outcome::Stapled(*n),
                    None => Outcome::Rejected("no response stapled".to_owned()),
                };
            }
            Outcome::Accepted
        }
        Err(DriveError::AlertReceived(a)) => Outcome::Rejected(names::alert_name(a)),
        Err(DriveError::Timeout) => Outcome::Timeout,
        Err(DriveError::Truncated | DriveError::Closed) => {
            Outcome::Rejected("connection closed".to_owned())
        }
        Err(DriveError::Tls(e)) => Outcome::Failed(format!("{e:?}")),
        Err(e) => Outcome::Failed(e.to_string()),
    }
}

fn run_all(
    addr: std::net::SocketAddr,
    sni: &str,
    cands: Vec<Candidate>,
    timeout: Duration,
    workers: usize,
) -> Vec<(Candidate, Outcome)> {
    let queue: Mutex<VecDeque<(usize, Candidate)>> =
        Mutex::new(cands.into_iter().enumerate().collect());
    let results: Mutex<Vec<(usize, Candidate, Outcome)>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let next = queue.lock().ok().and_then(|mut q| q.pop_front());
                    let Some((i, c)) = next else { break };
                    let o = attempt(addr, sni, &c, timeout);
                    if let Ok(mut r) = results.lock() {
                        r.push((i, c, o));
                    }
                }
            });
        }
    });
    let mut v = results.into_inner().unwrap_or_default();
    v.sort_by_key(|(i, _, _)| *i);
    v.into_iter().map(|(_, c, o)| (c, o)).collect()
}

fn cand(category: &'static str, name: String, version: ProtocolVersion) -> Candidate {
    Candidate {
        category,
        name,
        version,
        suites: Vec::new(),
        groups: Vec::new(),
        sigalgs: Vec::new(),
        ocsp: false,
    }
}

/// Runs `probe`.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    let usage = |m: String| {
        out.error(&m);
        out.event(&Json::obj(vec![
            ("event", Json::str("result")),
            ("outcome", Json::str("usage")),
            ("exit_code", Json::UInt(2)),
            ("error", Json::str(m.clone())),
        ]));
        exit::USAGE
    };
    let (host, port) = match split_host_port(&args.positionals[0]) {
        Ok(x) => x,
        Err(e) => return usage(e),
    };
    let secs = match args.number("timeout") {
        Ok(v) => v.unwrap_or(5),
        Err(e) => return usage(e.0),
    };
    if secs == 0 || secs > 3600 {
        return usage("--timeout must be between 1 and 3600".into());
    }
    let conc = match args.number("concurrency") {
        Ok(v) => v.unwrap_or(1),
        Err(e) => return usage(e.0),
    };
    if !(1..=16).contains(&conc) {
        return usage("--concurrency must be between 1 and 16".into());
    }
    let timeout = Duration::from_secs(secs);
    let sni = args.value("sni").unwrap_or(&host).to_owned();
    let Some(addr) = (host.as_str(), port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
    else {
        out.error(&format!("cannot resolve {host}"));
        return exit::IO;
    };
    out.info(&format!(
        "tlskit probe {}  (peer {addr}; no certificate is validated)",
        args.positionals[0]
    ));
    let workers = usize::try_from(conc).unwrap_or(1);

    // Stage 1: versions. The first attempt also tells whether the server is reachable at all.
    // The version attempts offer every scheme probed below, so that a server whose key needs `ecdsa_secp521r1_sha512` or
    // an `rsa_pss_pss_*` scheme (which the default list lacks) is still found to speak the version.
    let mut v13 = cand("version", "TLS 1.3".into(), ProtocolVersion::Tls13);
    v13.sigalgs = SIGS_13.to_vec();
    let mut v12 = cand("version", "TLS 1.2".into(), ProtocolVersion::Tls12);
    v12.sigalgs = SIGS_12.to_vec();
    let mut versions = vec![v13, v12];
    if args.flag("legacy-tls") {
        versions.push(cand("version", "TLS 1.1".into(), ProtocolVersion::Tls11));
        versions.push(cand("version", "TLS 1.0".into(), ProtocolVersion::Tls10));
    }
    if TcpStream::connect_timeout(&addr, timeout).is_err() {
        out.error(&format!("cannot connect to {addr}"));
        out.event(&Json::obj(vec![
            ("event", Json::str("result")),
            ("outcome", Json::str("io_error")),
            ("exit_code", Json::UInt(4)),
            ("error", Json::str(format!("cannot connect to {addr}"))),
        ]));
        return exit::IO;
    }
    let mut all: Vec<(Candidate, Outcome)> = run_all(addr, &sni, versions, timeout, workers);
    let ok_versions: Vec<ProtocolVersion> = all
        .iter()
        .filter(|(_, o)| *o == Outcome::Accepted)
        .map(|(c, _)| c.version)
        .collect();
    // Stage 2: for each accepted version, suites, groups and signature schemes, each offered alone.
    let mut stage2 = Vec::new();
    for v in &ok_versions {
        let (suites, sigs): (&[u16], &[u16]) = match v {
            ProtocolVersion::Tls13 => (&SUITES_13, &SIGS_13),
            ProtocolVersion::Tls12 => (&SUITES_12, &SIGS_12),
            // TLS 1.0 and 1.1 are probed only with --legacy-tls (RFC 8996); they have no `signature_algorithms`.
            ProtocolVersion::Tls10 | ProtocolVersion::Tls11 => (&SUITES_LEGACY, &[]),
        };
        let groups: Vec<u16> = match v {
            ProtocolVersion::Tls13 => GROUPS
                .iter()
                .chain(&GROUPS_FFDHE)
                .chain(&GROUPS_MLKEM)
                .copied()
                .collect(),
            ProtocolVersion::Tls12 => GROUPS.to_vec(),
            ProtocolVersion::Tls10 | ProtocolVersion::Tls11 => GROUPS_LEGACY.to_vec(),
        };
        for s in suites {
            let mut c = cand("suite", names::suite(*s), *v);
            c.suites = vec![*s];
            c.sigalgs = sigs.to_vec();
            stage2.push(c);
        }
        for g in groups {
            let mut c = cand("group", names::group(g), *v);
            c.groups = vec![g];
            c.sigalgs = sigs.to_vec();
            stage2.push(c);
        }
        for s in sigs {
            let mut c = cand("sigalg", names::scheme(*s), *v);
            c.sigalgs = vec![*s];
            stage2.push(c);
        }
        // RFC 6066 section 8: asked of TLS 1.3 and TLS 1.2 only; the legacy engine does not read the message.
        if matches!(v, ProtocolVersion::Tls13 | ProtocolVersion::Tls12) {
            let mut c = cand("status", "certificate_status (OCSP)".into(), *v);
            c.ocsp = true;
            c.sigalgs = sigs.to_vec();
            stage2.push(c);
        }
    }
    all.extend(run_all(addr, &sni, stage2, timeout, workers));

    let mut last = String::new();
    for (c, o) in &all {
        let heading = match c.category {
            "version" => "protocol versions".to_owned(),
            "suite" => format!("cipher suites ({})", vname(c.version)),
            "group" => format!("key exchange groups ({})", vname(c.version)),
            "status" => format!("certificate status ({})", vname(c.version)),
            _ => format!("signature schemes ({})", vname(c.version)),
        };
        if heading != last {
            out.info(&heading);
            last = heading;
        }
        out.info(&format!("  {:<50} {}", c.name, o.text()));
        out.event(&Json::obj(vec![
            ("event", Json::str("probe")),
            ("category", Json::str(c.category)),
            ("name", Json::str(c.name.clone())),
            ("version", Json::str(vname(c.version))),
            ("outcome", Json::str(o.word())),
            ("detail", Json::str(o.text())),
        ]));
    }
    let accepted = all.iter().filter(|(_, o)| *o == Outcome::Accepted).count();
    let code = if ok_versions.is_empty() {
        exit::FAILURE
    } else {
        exit::OK
    };
    out.event(&Json::obj(vec![
        ("event", Json::str("result")),
        (
            "outcome",
            Json::str(if code == 0 {
                "ok"
            } else {
                "no_handshake_succeeded"
            }),
        ),
        ("exit_code", Json::UInt(code as u64)),
        (
            "error",
            if code == 0 {
                Json::Null
            } else {
                Json::str("no handshake succeeded")
            },
        ),
        ("alert", Json::Null),
        ("attempts", Json::UInt(all.len() as u64)),
        ("accepted", Json::UInt(accepted as u64)),
    ]));
    if code != 0 {
        out.error("no handshake succeeded with any protocol version");
    }
    code
}
