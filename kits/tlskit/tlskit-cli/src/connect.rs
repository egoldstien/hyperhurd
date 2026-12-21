//! `tlskit connect HOST:PORT`: a TCP and TLS client over `tlskit-io`.

use std::io::{IsTerminal, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

use tlskit::auth::{Authenticator, ProtocolVersion};
use tlskit::resume::{
    KdfHash, MemorySessionStore, Policy12, Secret, Session12, SessionStore, Ticket12, Ticket13,
};
use tlskit::rsa::RsaVerifyPolicy;
use tlskit::tls;
use tlskit::tls13;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::StreamEngine;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

use crate::args::{Args, Flag, Spec};
use crate::common::{
    CNSA2_FLAG, ClientSettings, EXTERNAL_PSK_FLAG, Failure, chain_json, classify, client_flags,
    cnsa2_excludes, now_unix_ms, result_json, split_host_port, timeout_secs, trust_flags,
    trust_mode,
};
use crate::json::Json;
use crate::keylog::{self, Tls13Secrets};
use crate::names;
use crate::out::{Out, exit};
use crate::session::{self, Stored};
use crate::trust::{CliAuth, SharedRecord, Signature, Trust};

/// The `--help` of `connect`.
#[must_use]
pub fn spec() -> Spec {
    let mut flags = client_flags();
    flags.extend(trust_flags());
    flags.push(CNSA2_FLAG);
    flags.push(EXTERNAL_PSK_FLAG);
    flags.extend([
        Flag { name: "send", value: Some("TEXT"), help: "send TEXT after the handshake (default: pipe stdin when it is not a terminal)" },
        Flag { name: "send-file", value: Some("PATH"), help: "send the contents of a file after the handshake" },
        Flag { name: "no-wait", value: None, help: "do not wait for a reply after sending" },
        Flag { name: "idle", value: Some("MS"), help: "after data arrived, stop waiting for more after MS milliseconds (default 1000)" },
        Flag { name: "max-receive", value: Some("BYTES"), help: "stop and fail (exit 4) when the peer has sent more than BYTES of application data (default 268435456, 256 MiB)" },
        Flag { name: "session-file", value: Some("PATH"), help: "resume from, and store the new ticket in, this file (TLS 1.3 unless --max-version 1.2)" },
        Flag { name: "cert", value: Some("PEM"), help: "client certificate chain, leaf first (PEM), sent when the server requests one; needs --key" },
        Flag { name: "key", value: Some("PEM"), help: "private key of the client certificate (PKCS#8, PKCS#1 or SEC1 PEM, unencrypted); needs --cert" },
        Flag { name: "allow-missing-digest-null", value: None, help: "accept a TLS 1.2 RSA PKCS#1 v1.5 signature whose DigestInfo has no NULL hash parameters, as RFC 5246 section 4.7 asks (the default refuses it)" },
        Flag { name: "post-handshake-auth", value: None, help: "offer TLS 1.3 post-handshake authentication, so that the server may ask for the client certificate after the handshake" },
        Flag { name: "keylog", value: Some("PATH"), help: "append the traffic secrets in NSS key-log format (a packet analyser reads it); the only place secrets are written" },
    ]);
    Spec {
        name: "connect",
        summary: "Open a TCP connection, run the TLS handshake (1.3 and 1.2), print a readable report on stderr and exchange data on stdin/stdout.\nTrust: --pin sha256:<hex> | --pin spki-sha256:<hex> | --insecure (lab only). With none of them the server is refused: no trust store exists yet.\nExit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without close_notify.",
        positionals: &["HOST:PORT"],
        flags,
    }
}

/// What the report needs from a client engine, whichever it is.
pub trait View: StreamEngine {
    /// The negotiated version.
    fn version(&self) -> Option<ProtocolVersion>;
    /// The negotiated suite.
    fn suite(&self) -> Option<u16>;
    /// The group of the key exchange, as a code point.
    fn group(&self) -> Option<u16>;
    /// Whether the extended main secret is in use.
    fn ems(&self) -> Option<bool>;
    /// The ALPN protocol the server chose.
    fn alpn(&self) -> Option<Vec<u8>>;
    /// Whether the handshake resumed a session.
    fn resumed(&self) -> bool;
    /// Whether an external PSK went beside the certificate (RFC 9973).
    fn external_psk(&self) -> bool;
    /// The key-log lines for this connection.
    fn key_log(&self, random: &[u8; 32]) -> Vec<String>;
    /// The scheme of the client's `CertificateVerify`, when a client certificate was sent.
    fn client_scheme(&self) -> Option<u16>;
}

fn lines13(random: &[u8; 32], s: &tls13::Secrets) -> Vec<String> {
    keylog::tls13_lines(
        random,
        &Tls13Secrets {
            client_handshake: s.client_handshake_traffic_secret(),
            server_handshake: s.server_handshake_traffic_secret(),
            client_application: s.client_application_traffic_secret(),
            server_application: s.server_application_traffic_secret(),
            exporter: s.exporter_secret(),
        },
    )
}

impl<A: Authenticator> View for tls::Client<A> {
    fn version(&self) -> Option<ProtocolVersion> {
        tls::Client::version(self)
    }
    fn suite(&self) -> Option<u16> {
        self.cipher_suite()
    }
    fn ems(&self) -> Option<bool> {
        self.extended_main_secret()
    }
    fn alpn(&self) -> Option<Vec<u8>> {
        self.alpn_protocol()
    }
    fn group(&self) -> Option<u16> {
        self.named_group()
    }
    fn resumed(&self) -> bool {
        tls::Client::resumed(self)
    }
    fn external_psk(&self) -> bool {
        self.external_psk_with_certificate()
    }
    fn client_scheme(&self) -> Option<u16> {
        self.client_signature_scheme().map(|s| s.0)
    }
    fn key_log(&self, random: &[u8; 32]) -> Vec<String> {
        if let Some(s) = self.tls13_secrets() {
            lines13(random, s)
        } else if let Some(m) = self.tls12_main_secret() {
            vec![keylog::tls12_line(random, m)]
        } else {
            Vec::new()
        }
    }
}

/// Everything one run carries around.
struct Ctx<'a> {
    out: &'a Out,
    rec: SharedRecord,
    trust: Trust,
    keylog: Option<String>,
    payload: Vec<u8>,
    wait: bool,
    idle: Duration,
    timeout: Duration,
    clock: MonotonicClock,
    client_random: Option<[u8; 32]>,
    extra: Vec<(&'static str, Json)>,
    wants_tickets: bool,
    /// `--ocsp`: a `status_request` was sent.
    ocsp_asked: bool,
    connect_ms: f64,
    /// The name the `server_name` extension carries (`None` for an IP literal).
    sni: Option<String>,
    /// `--max-receive`: the most application data the run accepts.
    max_receive: u64,
    /// `--cert` and `--key`: the chain and the key text, turned into a credential for each connection.
    client_cert: Option<ClientCert>,
}

/// The chain (DER) and the key text of `--cert` and `--key`.
type ClientCert = (Vec<Vec<u8>>, String);

impl Ctx<'_> {
    fn credentials(&self) -> Result<Vec<tlskit::auth::ClientCredential>, Failure> {
        match &self.client_cert {
            None => Ok(Vec::new()),
            Some((chain, key)) => crate::certs::client_credential(chain.clone(), key)
                .map(|c| vec![c])
                .map_err(Failure::usage),
        }
    }
}

/// Reads `--cert` and `--key`: both or neither.
fn load_client_cert(args: &Args) -> Result<Option<ClientCert>, Failure> {
    let (cert, key) = (args.value("cert"), args.value("key"));
    let (Some(cert), Some(key)) = (cert, key) else {
        if cert.is_some() || key.is_some() {
            return Err(Failure::usage("--cert and --key go together"));
        }
        return Ok(None);
    };
    let cert_text =
        std::fs::read_to_string(cert).map_err(|e| Failure::usage(format!("--cert {cert}: {e}")))?;
    let key_text =
        std::fs::read_to_string(key).map_err(|e| Failure::usage(format!("--key {key}: {e}")))?;
    let chain = crate::certs::load_chain(&cert_text)
        .map_err(|e| Failure::usage(format!("--cert {cert}: {e}")))?;
    crate::certs::load_private_key(&key_text)
        .map_err(|e| Failure::usage(format!("--key {key}: {e}")))?;
    Ok(Some((chain, key_text)))
}

/// The default of `--max-receive`: 256 MiB of application data.
pub const DEFAULT_MAX_RECEIVE: u64 = 256 << 20;

/// The most data `--send-file` or stdin may supply: the payload is held in memory.
pub const MAX_SEND: u64 = 64 << 20;

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Runs `connect`; the return value is the process exit code.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    let mut extra: Vec<(&'static str, Json)> = Vec::new();
    let failure = run_inner(args, &out, &mut extra).err();
    if let Some(f) = &failure {
        out.error(&f.message);
    }
    out.event(&result_json(failure.as_ref(), extra));
    failure.map_or(exit::OK, |f| f.code)
}

fn run_inner(args: &Args, out: &Out, extra: &mut Vec<(&'static str, Json)>) -> Result<(), Failure> {
    let target = &args.positionals[0];
    let (host, port) = split_host_port(target).map_err(Failure::usage)?;
    // --insecure would drop server authentication, and the session file cannot say that a ticket was a CNSA 2.0 one.
    cnsa2_excludes(
        args,
        &[
            "min-version",
            "max-version",
            "legacy-tls",
            "fallback-scsv",
            "suites",
            "groups",
            "sigalgs",
            "ems",
            "insecure",
            "allow-missing-digest-null",
            "session-file",
        ],
    )
    .map_err(Failure::usage)?;
    let settings = ClientSettings::from_args(args, &host).map_err(Failure::usage)?;
    let trust = trust_mode(args).map_err(Failure::usage)?;
    let timeout = Duration::from_secs(timeout_secs(args).map_err(Failure::usage)?);
    let idle = Duration::from_millis(
        args.number("idle")
            .map_err(|e| Failure::usage(e.0))?
            .unwrap_or(1000),
    );
    if args.value("send").is_some() && args.value("send-file").is_some() {
        return Err(Failure::usage("--send and --send-file exclude each other"));
    }
    if settings.external_psk.is_some() && args.value("session-file").is_some() {
        return Err(Failure::usage(
            "--external-psk-file and --session-file exclude each other (RFC 9973 section 5.1: no resumption PSK beside it)",
        ));
    }
    // Validate the offer before touching the network.
    let sni = settings
        .config()
        .map_err(Failure::usage)?
        .sni_name()
        .map(str::to_owned);
    let max_receive = args
        .number("max-receive")
        .map_err(|e| Failure::usage(e.0))?
        .unwrap_or(DEFAULT_MAX_RECEIVE);
    let client_cert = load_client_cert(args)?;
    if settings.cnsa2
        && client_cert.as_ref().is_some_and(|(_, key)| {
            crate::certs::mldsa_set(key) != Some(tlskit::mldsa::ParameterSet::MlDsa87)
        })
    {
        return Err(Failure::usage("--cnsa2 needs an ML-DSA-87 --key"));
    }
    let payload = read_payload(args)?;
    let stored = match args.value("session-file") {
        Some(p) => session::read(Path::new(p)).map_err(Failure::usage)?,
        None => None,
    };

    if trust == Trust::Insecure {
        out.warn("--insecure: the server's certificate chain is NOT validated. Anyone on the path can impersonate this server. Pin it with --pin for a real check.");
    }

    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| Failure::io(format!("cannot resolve {host}: {e}")))?
        .next()
        .ok_or_else(|| Failure::io(format!("{host} has no address")))?;
    let clock = MonotonicClock::new();
    let t0 = Instant::now();
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| Failure::io(format!("cannot connect to {addr}: {e}")))?;
    let connect_ms = ms(t0.elapsed());
    out.event(&Json::obj(vec![
        ("event", Json::str("connected")),
        ("peer", Json::str(addr.to_string())),
        ("connect_ms", Json::UInt(connect_ms as u64)),
    ]));
    extra.push(("peer", Json::str(addr.to_string())));

    let (auth, rec) = CliAuth::new(trust.clone());
    let auth = auth.with_rsa_policy(if args.flag("allow-missing-digest-null") {
        RsaVerifyPolicy::AcceptMissingNullParameters
    } else {
        RsaVerifyPolicy::Strict
    });
    let mut ctx = Ctx {
        out,
        rec,
        trust,
        keylog: args.value("keylog").map(str::to_owned),
        payload,
        wait: !args.flag("no-wait"),
        idle,
        timeout,
        clock,
        client_random: None,
        extra: Vec::new(),
        wants_tickets: args.value("session-file").is_some(),
        ocsp_asked: args.flag("ocsp"),
        connect_ms,
        sni,
        max_receive,
        client_cert,
    };
    out.info(&format!("tlskit connect {target}  (peer {addr})"));
    if settings.cnsa2 {
        out.info("  profile      CNSA 2.0 (draft); the certificate chain and revocation status are NOT checked against it");
    }
    let result = if let Some(path) = args.value("session-file") {
        run_resumable(&settings, auth, stream, &mut ctx, Path::new(path), stored)
    } else {
        let config = settings.config().map_err(Failure::usage)?;
        let credentials = ctx.credentials()?;
        match tls::Client::new(config, random::boxed(), auth) {
            Ok(mut client) => {
                client.set_client_credentials(credentials);
                drive(client, stream, &mut ctx).0
            }
            Err(e) => Err(Failure::io(format!("cannot start the handshake: {e:?}"))),
        }
    };
    extra.append(&mut ctx.extra);
    result
}

fn read_payload(args: &Args) -> Result<Vec<u8>, Failure> {
    if let Some(t) = args.value("send") {
        return Ok(t.as_bytes().to_vec());
    }
    if let Some(p) = args.value("send-file") {
        let file =
            std::fs::File::open(p).map_err(|e| Failure::usage(format!("--send-file {p}: {e}")))?;
        return read_capped(file, MAX_SEND, &format!("--send-file {p}")).map_err(Failure::usage);
    }
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Ok(Vec::new());
    }
    read_capped(stdin.lock(), MAX_SEND, "stdin").map_err(Failure::usage)
}

/// Reads `from` to its end, refusing more than `limit` octets (one more is read to tell "exactly the limit" from
/// "more"), so memory stays bounded whatever is piped in.
///
/// # Errors
///
/// The reader failed, or it holds more than `limit` octets.
pub fn read_capped(from: impl Read, limit: u64, what: &str) -> Result<Vec<u8>, String> {
    let mut v = Vec::new();
    from.take(limit.saturating_add(1))
        .read_to_end(&mut v)
        .map_err(|e| format!("{what}: {e}"))?;
    if v.len() as u64 > limit {
        return Err(format!(
            "{what} holds more than {limit} octets, the most one run sends"
        ));
    }
    Ok(v)
}

/// Runs the handshake and the data exchange over `stream`; gives the engine back for ticket collection.
fn drive<E: View>(
    mut engine: E,
    mut stream: TcpStream,
    ctx: &mut Ctx<'_>,
) -> (Result<(), Failure>, Option<E>) {
    let flight = engine.take_output();
    ctx.client_random = keylog::client_random_of_first_flight(&flight);
    if let Err(e) = stream.write_all(&flight).and_then(|()| stream.flush()) {
        return (
            Err(Failure::io(format!("sending the ClientHello: {e}"))),
            Some(engine),
        );
    }
    let mut driver = match TcpDriver::new(engine, stream, ctx.clock) {
        Ok(d) => d,
        Err(e) => return (Err(Failure::io(format!("socket setup: {e}"))), None),
    };
    let r = session_phase(&mut driver, ctx);
    (r, Some(driver.into_engine()))
}

fn session_phase<E: View>(d: &mut TcpDriver<E>, ctx: &mut Ctx<'_>) -> Result<(), Failure> {
    let t = Instant::now();
    if let Err(e) = d.handshake(ctx.timeout) {
        print_chain_after_failure(ctx);
        return Err(classify(&e, &ctx.rec.borrow(), true));
    }
    let hs_ms = ms(t.elapsed());
    report(ctx, d.engine(), hs_ms);
    write_keylog(ctx, d.engine());
    exchange(d, ctx)
}

fn print_chain_after_failure(ctx: &Ctx<'_>) {
    let rec = ctx.rec.borrow();
    if rec.chain.is_empty() {
        return;
    }
    ctx.out
        .info("certificate chain the server sent (display only, not validated):");
    for (i, der) in rec.chain.iter().enumerate() {
        ctx.out.info(&format!("  [{i}]"));
        for l in crate::certs::describe(der).lines() {
            ctx.out.info(&format!("      {l}"));
        }
    }
    if rec.trust_failure.is_some() {
        let leaf = crate::certs::describe(&rec.chain[0]);
        ctx.out.info("to trust this server, pin it:");
        ctx.out.info(&format!("  --pin {}", leaf.pin()));
        if let Some(k) = leaf.spki_sha256 {
            ctx.out.info(&format!(
                "  --pin spki-sha256:{}   (its public key; survives re-issued certificates)",
                names::hex(&k)
            ));
        }
    }
    ctx.out.event(&Json::obj(vec![
        ("event", Json::str("chain")),
        ("chain", chain_json(&rec.chain)),
    ]));
}

/// What the JSON says about 0-RTT: this tool never offers it (it is opt-in in the library and off by default).
pub const EARLY_DATA: &str = "not_offered";

fn report<E: View>(ctx: &mut Ctx<'_>, e: &E, hs_ms: f64) {
    let rec = ctx.rec.borrow().clone();
    let version = e.version().map(|v| match v {
        ProtocolVersion::Tls10 => "TLS 1.0",
        ProtocolVersion::Tls11 => "TLS 1.1",
        ProtocolVersion::Tls12 => "TLS 1.2",
        ProtocolVersion::Tls13 => "TLS 1.3",
    });
    let suite = e.suite();
    let alpn = e.alpn().map(|a| names::printable(&a));
    let sig_text = match (&rec.scheme, &rec.signature) {
        (Some(s), Signature::Verified) => {
            format!("{} (verified under the leaf key)", names::scheme(*s))
        }
        (Some(s), Signature::Unchecked(why)) => {
            format!("{} (NOT verified: {why})", names::scheme(*s))
        }
        (Some(s), _) => names::scheme(*s),
        (None, _) => "none (no certificate was used)".to_owned(),
    };
    let trust_text = match (&ctx.trust, e.resumed()) {
        (_, true) => "resumed session (no certificate exchanged)",
        (Trust::Pins(_), _) => "pinned (the leaf matches a pin)",
        (Trust::Insecure, _) => "INSECURE: chain not validated",
        (Trust::Refuse, _) => "refused",
    };
    ctx.out
        .info(&format!("  connected    {:.1} ms", ctx.connect_ms));
    ctx.out.info(&format!("  handshake    {hs_ms:.1} ms"));
    ctx.out
        .info(&format!("  version      {}", version.unwrap_or("?")));
    if matches!(
        e.version(),
        Some(ProtocolVersion::Tls10 | ProtocolVersion::Tls11)
    ) {
        ctx.out.warn(&format!(
            "{} was negotiated: RFC 8996 says it MUST NOT be used (--legacy-tls is for peers that cannot do better)",
            version.unwrap_or("?")
        ));
    }
    ctx.out.info(&format!(
        "  suite        {}",
        suite.map_or_else(|| "?".to_owned(), names::suite)
    ));
    let group = e
        .group()
        .map(|g| tls::group_name(g).map_or_else(|| format!("unknown ({g:#06x})"), str::to_owned));
    ctx.out.info(&format!(
        "  group        {}",
        group
            .as_deref()
            .unwrap_or("none (resumed TLS 1.2 sessions have no key exchange)")
    ));
    ctx.out.info(&format!("  signature    {sig_text}"));
    ctx.out.info(&format!(
        "  ems          {}",
        e.ems().map_or("?", |b| if b { "yes" } else { "no" })
    ));
    ctx.out.info(&format!(
        "  resumed      {}",
        if e.resumed() { "yes" } else { "no" }
    ));
    ctx.out.info(&format!(
        "  alpn         {}",
        alpn.as_deref().unwrap_or("none")
    ));
    ctx.out.info(&format!(
        "  sni          {}",
        ctx.sni.as_deref().unwrap_or("none (not sent)")
    ));
    ctx.out
        .info("  early data   not offered (0-RTT is off in this tool)");
    ctx.out.info(&format!("  trust        {trust_text}"));
    let ocsp_text = if rec.ocsp.is_empty() {
        ctx.ocsp_asked.then(|| "none stapled".to_owned())
    } else {
        Some(
            rec.ocsp
                .iter()
                .map(|(i, n)| format!("[{i}] {n} octets"))
                .collect::<Vec<_>>()
                .join(", ")
                + " (NOT validated: the tool parses no OCSP response)",
        )
    };
    if let Some(t) = &ocsp_text {
        ctx.out.info(&format!("  ocsp         {t}"));
    }
    if let Some(s) = e.client_scheme() {
        ctx.out.info(&format!(
            "  client auth  certificate sent, CertificateVerify {}",
            names::scheme(s)
        ));
    }
    if rec.chain.is_empty() {
        ctx.out.info("  certificates none");
    } else {
        ctx.out
            .info("  certificate chain (display only, never a trust decision):");
        for (i, der) in rec.chain.iter().enumerate() {
            ctx.out.info(&format!("    [{i}]"));
            for l in crate::certs::describe(der).lines() {
                ctx.out.info(&format!("        {l}"));
            }
        }
    }
    if ctx.trust == Trust::Insecure {
        for (i, der) in rec.chain.iter().enumerate() {
            ctx.out.always(&format!(
                "WARNING: [{i}] sha256:{}",
                names::hex(&crate::certs::describe(der).sha256)
            ));
        }
    }
    let sig_json = match &rec.signature {
        Signature::Verified => "verified",
        Signature::Unchecked(_) => "unchecked",
        Signature::Failed(_) => "failed",
        Signature::NotChecked => "not_applicable",
    };
    let trust_json = match (&ctx.trust, e.resumed()) {
        (_, true) => "resumed",
        (Trust::Pins(_), _) => "pinned",
        (Trust::Insecure, _) => "insecure",
        (Trust::Refuse, _) => "refused",
    };
    ctx.out.event(&Json::obj(vec![
        ("event", Json::str("handshake")),
        ("version", Json::opt_str(version)),
        ("suite", Json::opt_str(suite.map(names::suite))),
        (
            "suite_id",
            suite.map_or(Json::Null, |s| Json::UInt(u64::from(s))),
        ),
        ("group", Json::opt_str(group.clone())),
        (
            "group_id",
            e.group().map_or(Json::Null, |g| Json::UInt(u64::from(g))),
        ),
        (
            "signature_scheme",
            Json::opt_str(rec.scheme.map(names::scheme)),
        ),
        ("signature", Json::str(sig_json)),
        ("ems", e.ems().map_or(Json::Null, Json::Bool)),
        ("resumed", Json::Bool(e.resumed())),
        ("alpn", Json::opt_str(alpn.clone())),
        ("sni", Json::opt_str(ctx.sni.clone())),
        ("early_data", Json::str(EARLY_DATA)),
        ("trust", Json::str(trust_json)),
        (
            "ocsp",
            Json::Arr(
                rec.ocsp
                    .iter()
                    .map(|(i, n)| {
                        Json::obj(vec![
                            ("entry", Json::UInt(*i as u64)),
                            ("bytes", Json::UInt(*n as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "client_signature_scheme",
            Json::opt_str(e.client_scheme().map(names::scheme)),
        ),
        ("connect_ms", Json::UInt(ctx.connect_ms as u64)),
        ("handshake_ms", Json::UInt(hs_ms as u64)),
        ("chain", chain_json(&rec.chain)),
    ]));
    ctx.extra.push(("version", Json::opt_str(version)));
    ctx.extra
        .push(("suite", Json::opt_str(suite.map(names::suite))));
    ctx.extra.push(("group", Json::opt_str(group)));
    ctx.extra.push((
        "signature_scheme",
        Json::opt_str(rec.scheme.map(names::scheme)),
    ));
    ctx.extra.push(("alpn", Json::opt_str(alpn)));
    ctx.extra.push(("sni", Json::opt_str(ctx.sni.clone())));
    ctx.extra.push(("early_data", Json::str(EARLY_DATA)));
    ctx.extra.push(("resumed", Json::Bool(e.resumed())));
    if e.external_psk() {
        ctx.out
            .info("  external PSK used together with the certificate (RFC 9973)");
        ctx.extra
            .push(("external_psk_with_certificate", Json::Bool(true)));
    }
    ctx.extra.push(("trust", Json::str(trust_json)));
    ctx.extra.push(("certificates", chain_json(&rec.chain)));
}

fn write_keylog<E: View>(ctx: &Ctx<'_>, e: &E) {
    let Some(path) = &ctx.keylog else { return };
    let Some(random) = ctx.client_random else {
        ctx.out
            .warn("--keylog: the ClientHello random could not be read; nothing written");
        return;
    };
    let lines = e.key_log(&random);
    match keylog::append(Path::new(path), &lines) {
        Ok(()) => {
            ctx.out.info(&format!(
                "  keylog       {} line(s) appended to {path}",
                lines.len()
            ));
            ctx.out.event(&Json::obj(vec![
                ("event", Json::str("keylog")),
                ("lines", Json::UInt(lines.len() as u64)),
            ]));
        }
        Err(err) => ctx
            .out
            .warn(&format!("--keylog: cannot write {path}: {err}")),
    }
}

fn exchange<E: View>(d: &mut TcpDriver<E>, ctx: &mut Ctx<'_>) -> Result<(), Failure> {
    let fail = |e: &tlskit_io::DriveError, ctx: &Ctx<'_>| classify(e, &ctx.rec.borrow(), false);
    let mut received = 0u64;
    let mut peer_closed = false;
    if ctx.wants_tickets && d.engine().version() == Some(ProtocolVersion::Tls13) {
        // Tickets follow the server's Finished; give them a moment to arrive.
        let end = Instant::now() + Duration::from_millis(250);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match d.next_event(left) {
                Ok(tlskit::tls::Event::ApplicationData(b)) => {
                    if !deliver(ctx, &mut received, &b) {
                        return Err(over_limit(ctx, 0, received));
                    }
                }
                Ok(tlskit::tls::Event::PeerClosed) => {
                    peer_closed = true;
                    break;
                }
                Ok(_) => {}
                Err(tlskit_io::DriveError::Timeout) => break,
                Err(e) => return Err(fail(&e, ctx)),
            }
        }
    }
    let payload = std::mem::take(&mut ctx.payload);
    let sent = payload.len() as u64;
    for chunk in payload.chunks(8192) {
        if let Err(e) = d.send(chunk) {
            return Err(fail(&e, ctx));
        }
    }
    if sent > 0 {
        ctx.out.event(&Json::obj(vec![
            ("event", Json::str("data_sent")),
            ("bytes", Json::UInt(sent)),
        ]));
    }
    if ctx.wait && !peer_closed {
        loop {
            let t = if received == 0 && sent > 0 {
                ctx.timeout
            } else {
                ctx.idle
            };
            match d.recv(t) {
                Ok(Some(b)) => {
                    if !deliver(ctx, &mut received, &b) {
                        return Err(over_limit(ctx, sent, received));
                    }
                }
                Ok(None) => {
                    peer_closed = true;
                    break;
                }
                Err(tlskit_io::DriveError::Timeout) if received > 0 || sent == 0 => break,
                Err(e) => {
                    finish_counts(ctx, sent, received);
                    return Err(fail(&e, ctx));
                }
            }
        }
    }
    if !peer_closed {
        let _ = d.close();
        // Collect the peer's close_notify if it comes promptly; nothing here is an error.
        while let Ok(Some(b)) = d.recv(Duration::from_millis(300)) {
            if !deliver(ctx, &mut received, &b) {
                return Err(over_limit(ctx, sent, received));
            }
        }
    }
    finish_counts(ctx, sent, received);
    ctx.out.event(&Json::obj(vec![
        ("event", Json::str("closed")),
        ("clean", Json::Bool(true)),
    ]));
    Ok(())
}

/// Writes what the peer sent, but no more than `--max-receive` octets in all; false once the limit was passed.
fn deliver(ctx: &Ctx<'_>, received: &mut u64, b: &[u8]) -> bool {
    let room = ctx.max_receive.saturating_sub(*received);
    let take = usize::try_from(room).map_or(b.len(), |r| r.min(b.len()));
    ctx.out.data(&b[..take]);
    *received += take as u64;
    take == b.len()
}

/// The failure for a peer that sent more than `--max-receive` (the connection is dropped, not closed politely).
fn over_limit(ctx: &mut Ctx<'_>, sent: u64, received: u64) -> Failure {
    finish_counts(ctx, sent, received);
    Failure::io(format!(
        "the peer sent more than --max-receive ({} octets); stopped reading",
        ctx.max_receive
    ))
}

fn finish_counts(ctx: &mut Ctx<'_>, sent: u64, received: u64) {
    ctx.out.event(&Json::obj(vec![
        ("event", Json::str("data_received")),
        ("bytes", Json::UInt(received)),
    ]));
    ctx.extra.push(("bytes_sent", Json::UInt(sent)));
    ctx.extra.push(("bytes_received", Json::UInt(received)));
}

// ---- resumption: the facade does it, the CLI only maps the file to and from a store ----

/// Added to the monotonic clock so that a stored session's age can be subtracted without underflow: the facade, the
/// store and the driver all count in this one scale (the driver is wrapped in [`Biased`]).
const BIAS_MS: u64 = 1 << 40;

/// An engine whose clock readings are shifted by [`BIAS_MS`] on their way in.
struct Biased<E>(E);

impl<E: StreamEngine> StreamEngine for Biased<E> {
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> tlskit::Result<()> {
        self.0.handle_input(data, now_ms.saturating_add(BIAS_MS))
    }
    fn take_output(&mut self) -> Vec<u8> {
        self.0.take_output()
    }
    fn poll_event(&mut self) -> Option<tls::Event> {
        self.0.poll_event()
    }
    fn send_application_data(&mut self, data: &[u8]) -> tlskit::Result<()> {
        self.0.send_application_data(data)
    }
    fn close(&mut self) -> tlskit::Result<()> {
        self.0.close()
    }
    fn transport_closed(&mut self) {
        self.0.transport_closed();
    }
    fn is_established(&self) -> bool {
        self.0.is_established()
    }
}

impl<E: View> View for Biased<E> {
    fn version(&self) -> Option<ProtocolVersion> {
        self.0.version()
    }
    fn suite(&self) -> Option<u16> {
        self.0.suite()
    }
    fn group(&self) -> Option<u16> {
        self.0.group()
    }
    fn ems(&self) -> Option<bool> {
        self.0.ems()
    }
    fn alpn(&self) -> Option<Vec<u8>> {
        self.0.alpn()
    }
    fn client_scheme(&self) -> Option<u16> {
        self.0.client_scheme()
    }
    fn resumed(&self) -> bool {
        self.0.resumed()
    }
    fn external_psk(&self) -> bool {
        self.0.external_psk()
    }
    fn key_log(&self, random: &[u8; 32]) -> Vec<String> {
        self.0.key_log(random)
    }
}

/// The session file's content as entries of a store (an expired ticket is dropped, with a note).
fn load_store(
    stored: Option<Stored>,
    server_name: &str,
    unix_now: u64,
    cfg_now: u64,
    out: &Out,
) -> MemorySessionStore {
    let mut store = MemorySessionStore::new(8, Policy12::default());
    let Some(stored) = stored.filter(|st| st.server().eq_ignore_ascii_case(server_name)) else {
        return store;
    };
    match stored {
        Stored::Tls13 {
            server,
            suite,
            sha384,
            identity,
            psk,
            lifetime_secs,
            age_add,
            received_unix_ms,
        } => {
            let age = unix_now.saturating_sub(received_unix_ms);
            if age > u64::from(lifetime_secs) * 1000 {
                out.info("  session-file the stored ticket has expired; doing a full handshake");
            } else if let Ok(t) = Ticket13::from_parts(
                &identity,
                &psk,
                lifetime_secs,
                age_add,
                cfg_now.saturating_sub(age),
                suite,
                if sha384 {
                    KdfHash::Sha384
                } else {
                    KdfHash::Sha256
                },
                &server,
            ) {
                store.insert(t, cfg_now);
            }
        }
        Stored::Tls12 {
            server,
            suite,
            session_id,
            main_secret,
            ems,
            created_unix_ms,
            ticket,
        } => {
            let age = unix_now.saturating_sub(created_unix_ms);
            let created = cfg_now.saturating_sub(age);
            let ticket = ticket.and_then(|t| {
                let mut body = vec![0, 0, 0, 0];
                body.extend_from_slice(&u16::try_from(t.len()).ok()?.to_be_bytes());
                body.extend_from_slice(&t);
                Ticket12::decode(&body, created).ok().flatten()
            });
            store.insert12(
                Session12 {
                    session_id,
                    main_secret: Secret::new(main_secret),
                    suite,
                    extended_main_secret: ems,
                    created_at_ms: created,
                    server_name: server,
                    ticket,
                    // The facade this command drives never asks for `max_fragment_length`.
                    max_fragment_length: None,
                },
                cfg_now,
            );
        }
    }
    store
}

/// What the finished connection leaves in the store, as the one session the file holds: a TLS 1.3 ticket for a
/// TLS 1.3 connection, the newest TLS 1.2 session for a TLS 1.2 one.
fn stored_from(
    store: &mut MemorySessionStore,
    version: Option<ProtocolVersion>,
    server_name: &str,
    now: u64,
    unix_now: u64,
) -> Option<Stored> {
    match version? {
        ProtocolVersion::Tls13 => {
            let t = store.take(server_name, now)?;
            let age = now.saturating_sub(t.received_at_ms());
            Some(Stored::Tls13 {
                server: t.server_name().to_owned(),
                suite: t.suite(),
                sha384: t.hash() == KdfHash::Sha384,
                identity: t.identity().to_vec(),
                psk: t.psk().to_vec(),
                lifetime_secs: t.lifetime_secs(),
                age_add: t.age_add(),
                received_unix_ms: unix_now.saturating_sub(age),
            })
        }
        ProtocolVersion::Tls12 => {
            let s12 = store.get12(server_name, now)?;
            Some(Stored::Tls12 {
                server: s12.server_name.clone(),
                suite: s12.suite,
                session_id: s12.session_id.clone(),
                main_secret: s12.main_secret.as_bytes().to_vec(),
                ems: s12.extended_main_secret,
                created_unix_ms: unix_now,
                ticket: s12.ticket.as_ref().map(|t| t.as_bytes().to_vec()),
            })
        }
        // The CLI never offers TLS 1.0 or 1.1 and those versions keep no session.
        ProtocolVersion::Tls10 | ProtocolVersion::Tls11 => None,
    }
}

fn run_resumable(
    s: &ClientSettings,
    auth: CliAuth,
    stream: TcpStream,
    ctx: &mut Ctx<'_>,
    path: &Path,
    stored: Option<Stored>,
) -> Result<(), Failure> {
    let unix_now = now_unix_ms();
    let cfg_now = ctx.clock.now_ms() + BIAS_MS;
    let had_13_ticket = matches!(&stored, Some(Stored::Tls13 { server, .. }) if server.eq_ignore_ascii_case(&s.server_name));
    let had_12_session = matches!(&stored, Some(Stored::Tls12 { server, .. }) if server.eq_ignore_ascii_case(&s.server_name));
    let shared = tlskit_io::store::LockedStore::new(load_store(
        stored,
        &s.server_name,
        unix_now,
        cfg_now,
        ctx.out,
    ));
    let handle = shared.handle();
    let config = s.config_resuming(handle).map_err(Failure::usage)?;
    let mut client = tls::Client::new_at(config, random::boxed(), auth, cfg_now)
        .map_err(|e| Failure::io(format!("cannot start the handshake: {e:?}")))?;
    client.set_client_credentials(ctx.credentials()?);
    let (result, engine) = drive(Biased(client), stream, ctx);
    let version = engine.as_ref().and_then(|e| e.0.version());
    let now = ctx.clock.now_ms() + BIAS_MS;
    let saved = if result.is_ok() {
        stored_from(&mut shared.lock(), version, &s.server_name, now, unix_now)
    } else {
        None
    };
    // Persist: the new session replaces the old one. A TLS 1.3 ticket is spent whatever happened, and a TLS 1.2 session
    // the facade dropped after a fatal failure (RFC 5246 section 7.2.2) must not stay in the file either.
    let old_gone = (had_13_ticket && saved.is_none())
        || (had_12_session && shared.lock().get12(&s.server_name, now).is_none());
    match saved {
        Some(st) => match session::write(path, &st) {
            Ok(()) => ctx.out.info(&format!(
                "  session-file new session stored in {}",
                path.display()
            )),
            Err(e) => ctx.out.warn(&format!(
                "--session-file: cannot write {}: {e}",
                path.display()
            )),
        },
        None if old_gone => {
            let _ = std::fs::remove_file(path);
        }
        None => {}
    }
    result
}
