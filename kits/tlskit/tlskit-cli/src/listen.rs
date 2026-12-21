//! `tlskit listen PORT --cert chain.pem --key key.pem`: the crate's TLS test-peer servers over `tlskit-io`, for lab use
//! only. They are NOT hardened for exposure to an untrusted network (decision D3): they exist to test clients.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use tlskit::Result as TlsResult;
use tlskit::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ServerAuth, SignatureScheme, Verdict,
};
use tlskit::resume::{ExternalPsk, KdfHash, MemoryPskStore};
use tlskit::signer::{EcdsaSigner, MlDsaSigner, RsaPssSigner};
use tlskit::tls::ServerTls13;
use tlskit::tls12_msg::{CipherSuite as Suite12, NamedGroup as Group12};
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as Config12};
use tlskit::tls12_server_resume::{Resumption12, SessionCache12};
use tlskit::tls13::{CipherSuite as Suite13, ExtraSecrets, NamedGroup as Group13};
use tlskit::tls13_server::{
    Server as Server13, ServerConfig as Config13, ServerCredential, Signer as Signer13,
};
use tlskit::tls13_server_resume::{ExternalPskConfig, Resumption13, TicketKey, TicketLedger};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::StreamEngine;
use tlskit_io::random;
use tlskit_io::store::{LockedCache12, LockedLedger};
use tlskit_io::tcp::TcpDriver;
use tlskit_pki::key::PrivateKey;

use crate::args::{Args, Flag, Spec};
use crate::certs;
use crate::common::{
    CNSA2_FLAG, EXTERNAL_PSK_FLAG, cnsa2_excludes, csv, groups, load_external_psk, suites,
    timeout_secs, version_range,
};

/// Groups TLS 1.2 cannot use: the RFC 7919 finite-field groups and the ML-KEM groups.
fn is_tls13_only_group(g: u16) -> bool {
    matches!(g, 0x0100..=0x0104 | 0x0200..=0x0202 | 0x11eb..=0x11ed)
}
use crate::hello::{Peek, peek_client_hello};
use crate::json::Json;
use crate::names;
use crate::out::{Out, exit};

/// The `--help` of `listen`.
#[must_use]
pub fn spec() -> Spec {
    Spec {
        name: "listen",
        summary: "Serve TLS 1.3 and TLS 1.2 with the crate's test-peer server (LAB USE ONLY: not hardened for an untrusted network).\nEach connection echoes what it receives, or sends --reply TEXT once and closes.\nThe listener prints `listening on ADDR:PORT` on stderr (use PORT 0 for a free port).",
        positionals: &["PORT"],
        flags: vec![
            CNSA2_FLAG,
            EXTERNAL_PSK_FLAG,
            Flag {
                name: "cert",
                value: Some("PEM"),
                help: "certificate chain, leaf first (PEM) - required",
            },
            Flag {
                name: "key",
                value: Some("PEM"),
                help: "private key of the leaf (PKCS#8, PKCS#1 or SEC1 PEM, unencrypted; RSA, RSASSA-PSS, P-256, P-384, P-521 or ML-DSA, which serves TLS 1.3 only) - required",
            },
            Flag {
                name: "ocsp-file",
                value: Some("PATH"),
                help: "a DER OCSP response for the leaf, stapled to a client that sends status_request (RFC 6066 section 8; TLS 1.3 in the certificate entry, TLS 1.2 in a CertificateStatus message); the tool does not parse or refresh it",
            },
            Flag {
                name: "bind",
                value: Some("ADDR"),
                help: "address to bind (default 127.0.0.1)",
            },
            Flag {
                name: "alpn",
                value: Some("a,b"),
                help: "ALPN protocols to accept (TLS 1.3 only)",
            },
            Flag {
                name: "min-version",
                value: Some("1.2|1.3"),
                help: "lowest version served (default 1.2)",
            },
            Flag {
                name: "max-version",
                value: Some("1.2|1.3"),
                help: "highest version served (default 1.3)",
            },
            Flag {
                name: "suites",
                value: Some("a,b"),
                help: "cipher suites accepted (default: all the crate implements)",
            },
            Flag {
                name: "groups",
                value: Some("a,b"),
                help: "key exchange groups accepted: x25519, secp256r1, secp384r1, secp521r1, ffdhe2048..ffdhe8192, mlkem512, mlkem768, mlkem1024, x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024 (the ffdhe and ML-KEM groups are TLS 1.3 only and in no default); default: x25519, secp256r1, secp384r1",
            },
            Flag {
                name: "request-client-cert",
                value: None,
                help: "ask the client for a certificate; a client that has none is served unauthenticated",
            },
            Flag {
                name: "require-client-cert",
                value: None,
                help: "ask the client for a certificate and refuse one that sends none",
            },
            Flag {
                name: "client-pin",
                value: Some("PIN[,PIN]"),
                help: "accept only a client leaf matching `sha256:<hex>` or `spki-sha256:<hex>` (default: any chain whose CertificateVerify verifies under its own leaf key: a lab check of possession, no chain is validated)",
            },
            Flag {
                name: "reply",
                value: Some("TEXT"),
                help: "answer the first data with TEXT and close (default: echo)",
            },
            Flag {
                name: "no-resume",
                value: None,
                help: "do not issue or accept session tickets (default: tickets on, a fresh key per run)",
            },
            Flag {
                name: "once",
                value: None,
                help: "serve one connection, then exit (exit 0 if it succeeded)",
            },
            Flag {
                name: "timeout",
                value: Some("SECONDS"),
                help: "per-connection limit for the handshake and idle reads (default 10)",
            },
            Flag {
                name: "json",
                value: None,
                help: "events as JSON lines on stdout",
            },
            Flag {
                name: "quiet",
                value: None,
                help: "no per-connection report",
            },
        ],
    }
}

enum Signer13Any {
    Pss(RsaPssSigner),
    Ec(EcdsaSigner),
    MlDsa(MlDsaSigner),
}

impl Signer13 for Signer13Any {
    fn scheme(&self) -> SignatureScheme {
        match self {
            Self::Pss(s) => Signer13::scheme(s),
            Self::Ec(s) => Signer13::scheme(s),
            Self::MlDsa(s) => Signer13::scheme(s),
        }
    }
    fn sign(&mut self, content: &[u8]) -> TlsResult<Vec<u8>> {
        match self {
            Self::Pss(s) => Signer13::sign(s, content),
            Self::Ec(s) => Signer13::sign(s, content),
            Self::MlDsa(s) => Signer13::sign(s, content),
        }
    }
}

fn signer13(key: PrivateKey) -> Result<Signer13Any, String> {
    Ok(match key {
        PrivateKey::Rsa(k) => Signer13Any::Pss(RsaPssSigner::new(k, random::boxed())),
        PrivateKey::RsaPss { key, hash } => Signer13Any::Pss(certs::pss_pss_signer(key, hash)?),
        PrivateKey::P256(k) => Signer13Any::Ec(EcdsaSigner::p256(k)),
        PrivateKey::P384(k) => Signer13Any::Ec(EcdsaSigner::p384(k)),
        PrivateKey::P521(k) => Signer13Any::Ec(EcdsaSigner::p521(k)),
        PrivateKey::MlDsa(k) => Signer13Any::MlDsa(MlDsaSigner::new(*k, random::boxed())),
    })
}

/// What the listener learned about the client's certificate, for the report.
type SeenClient = std::sync::Arc<std::sync::Mutex<Option<String>>>;

/// The Authenticator of the listener's client authentication: the `CertificateVerify` must verify under the leaf's own key
/// and, with pins, the leaf must match one. NO chain is validated (the lab peer has no trust store).
struct ClientVerifier {
    pins: Vec<crate::trust::Pin>,
    seen: SeenClient,
}

impl Authenticator for ClientVerifier {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(tlskit::Alert::UnsupportedCertificate)
    }

    fn authenticate_client(&mut self, auth: &ClientAuth<'_>) -> Verdict {
        let Some(leaf) = auth.certificates.first() else {
            return Verdict::Reject(tlskit::Alert::BadCertificate);
        };
        if !self.pins.is_empty() && !crate::trust::CliAuth::pinned(&self.pins, leaf) {
            return Verdict::Reject(tlskit::Alert::BadCertificate);
        }
        match certs::verify_leaf(
            leaf,
            auth.scheme,
            auth.signed_content,
            auth.signature,
            auth.version,
        ) {
            certs::LeafCheck::Verified => {
                if let Ok(mut s) = self.seen.lock() {
                    *s = Some(format!(
                        "sha256:{} ({})",
                        names::hex(&tlskit_pki::spki::fingerprint_sha256(leaf)),
                        names::scheme(auth.scheme.0)
                    ));
                }
                Verdict::Accept
            }
            certs::LeafCheck::KeyUnavailable(_) => Verdict::Reject(tlskit::Alert::BadCertificate),
            certs::LeafCheck::Failed(a) => Verdict::Reject(a),
        }
    }
}

/// The request's scheme list: the library's usual one, with `ecdsa_secp521r1_sha512` after the other ECDSA schemes and
/// the three `rsa_pss_pss_*` schemes after `rsa_pss_rsae_*`, so a client whose only key is P-521 or `id-RSASSA-PSS`
/// (RFC 9846 section 4.3.3) can answer. Each is verified by `certs::verify_leaf`, which also checks that the scheme fits
/// the key in the certificate.
fn client_auth(mut c: ClientAuthConfig) -> ClientAuthConfig {
    let ecdsa384 = SignatureScheme::ECDSA_SECP384R1_SHA384;
    let at = c
        .signature_algorithms
        .iter()
        .position(|s| *s == ecdsa384)
        .map_or(c.signature_algorithms.len(), |i| i + 1);
    c.signature_algorithms
        .insert(at, tlskit::sigverify::ECDSA_SECP521R1_SHA512);
    let rsae512 = SignatureScheme::RSA_PSS_RSAE_SHA512;
    let at = c
        .signature_algorithms
        .iter()
        .position(|s| *s == rsae512)
        .map_or(c.signature_algorithms.len(), |i| i + 1);
    for (i, s) in [
        tlskit::sigverify::RSA_PSS_PSS_SHA256,
        tlskit::sigverify::RSA_PSS_PSS_SHA384,
        tlskit::sigverify::RSA_PSS_PSS_SHA512,
    ]
    .into_iter()
    .enumerate()
    {
        c.signature_algorithms.insert(at + i, s);
    }
    c
}

struct Setup {
    chain: Vec<Vec<u8>>,
    cert_text: String,
    key_text: String,
    min12: bool,
    max13: bool,
    suites: Vec<u16>,
    groups: Vec<u16>,
    alpn: Vec<Vec<u8>>,
    resume: bool,
    ticket_key: [u8; 32],
    cache: SessionCache12,
    ledger: TicketLedger,
    client_auth: Option<ClientAuthConfig>,
    client_pins: Vec<crate::trust::Pin>,
    ocsp: Option<Vec<u8>>,
    cnsa2: bool,
    /// `--external-psk-file`: required of every client, beside the certificate.
    external_psk: Option<ExternalPsk>,
}

fn client_verifier(s: &Setup) -> (Box<dyn Authenticator + Send>, SeenClient) {
    let seen = SeenClient::default();
    (
        Box::new(ClientVerifier {
            pins: s.client_pins.clone(),
            seen: seen.clone(),
        }),
        seen,
    )
}

/// The CNSA 2.0 preset server of the library: nothing of the profile is configured here.
fn build_cnsa2(s: &Setup) -> Result<(Server13<Signer13Any>, SeenClient), String> {
    let signer = signer13(certs::load_private_key(&s.key_text)?)?;
    let mut credential = ServerCredential::new(s.chain.clone(), signer);
    if let Some(ocsp) = &s.ocsp {
        credential = credential.with_ocsp_response(ocsp.clone());
    }
    let mut preset = ServerTls13::cnsa2_with_credentials(vec![credential])
        .map_err(|e| format!("CNSA 2.0 server: {e:?}"))?
        .with_alpn(s.alpn.clone());
    if s.client_auth.is_some() {
        preset = preset.require_client_certificate(Vec::new());
    }
    let (verifier, seen) = client_verifier(s);
    let server = preset
        .into_server(&mut random::OsRandom)
        .map_err(|e| format!("CNSA 2.0 server: {e:?}"))?
        .with_client_authenticator(verifier);
    Ok((external13(resumption13(server, s)?, s), seen))
}

/// The external PSK of `--external-psk-file`, required beside the certificate.
fn external13(server: Server13<Signer13Any>, s: &Setup) -> Server13<Signer13Any> {
    match &s.external_psk {
        Some(psk) => {
            let mut store = MemoryPskStore::new();
            store.insert(psk.clone());
            server.with_external_psks(ExternalPskConfig::with_certificate(Box::new(store)))
        }
        None => server,
    }
}

fn resumption13(
    mut server: Server13<Signer13Any>,
    s: &Setup,
) -> Result<Server13<Signer13Any>, String> {
    if s.resume {
        let mut r = Resumption13::new(
            TicketKey::new(s.ticket_key),
            Box::new(random::fail_closed().0),
        );
        r.ledger = Some(s.ledger.clone());
        let now = crate::common::now_unix_ms();
        r.now_ms = now;
        server = server
            .with_resumption(r)
            .map_err(|e| format!("TLS 1.3 resumption: {e:?}"))?;
        server.set_time(now);
    }
    Ok(server)
}

fn build13(s: &Setup) -> Result<(Server13<Signer13Any>, SeenClient), String> {
    if s.cnsa2 {
        return build_cnsa2(s);
    }
    let key = certs::load_private_key(&s.key_text)?;
    let mut cfg = Config13 {
        certificate_chain: s.chain.clone(),
        alpn: s.alpn.clone(),
        client_auth: s.client_auth.clone(),
        ..Config13::default()
    };
    let su: Vec<Suite13> = s
        .suites
        .iter()
        .filter(|c| (0x1301..=0x1305).contains(*c))
        .map(|c| Suite13(*c))
        .collect();
    if !s.suites.is_empty() {
        cfg.cipher_suites = su;
    }
    // A PSK works with the suites of its hash only, and the suite is chosen before the PSK.
    if let Some(psk) = &s.external_psk {
        cfg.cipher_suites
            .retain(|c| (c.0 == 0x1302) == (psk.hash() == KdfHash::Sha384));
        if cfg.cipher_suites.is_empty() {
            return Err("--suites lists no suite with the hash of the external PSK".into());
        }
    }
    if !s.groups.is_empty() {
        cfg.groups = s.groups.iter().map(|g| Group13(*g)).collect();
    }
    let extra_codes: Vec<u16> = cfg
        .groups
        .iter()
        .map(|g| g.0)
        .filter(|g| matches!(g, 0x0019 | 0x0100..=0x0104 | 0x0200..=0x0202 | 0x11eb..=0x11ed))
        .collect();
    let plain: Vec<Group13> = cfg
        .groups
        .iter()
        .filter(|g| !extra_codes.contains(&g.0))
        .map(|g| Group13(g.0))
        .collect();
    let inputs =
        random::server_inputs(&plain).map_err(|e| format!("cannot draw secrets: {e:?}"))?;
    let extra = ExtraSecrets::from_random(&mut random::OsRandom, &extra_codes)
        .map_err(|e| format!("cannot draw secrets: {e:?}"))?;
    let (verifier, seen) = client_verifier(s);
    let signer = signer13(key)?;
    let server = if let Some(ocsp) = &s.ocsp {
        let chain = std::mem::take(&mut cfg.certificate_chain);
        let credential = ServerCredential::new(chain, signer).with_ocsp_response(ocsp.clone());
        Server13::new_with_credentials(cfg, inputs, extra, vec![credential])
    } else {
        Server13::new_with_groups(cfg, inputs, extra, signer)
    };
    let server = server
        .map_err(|e| format!("TLS 1.3 server: {e:?}"))?
        .with_client_authenticator(verifier);
    Ok((external13(resumption13(server, s)?, s), seen))
}

fn build12(s: &Setup) -> Result<(Server12, SeenClient), String> {
    let key = certs::load_private_key(&s.key_text)?;
    let mut credential = Credential::ecdhe(s.chain.clone(), certs::server_signer12(key)?);
    if let Some(ocsp) = &s.ocsp {
        credential = credential.with_ocsp_response(ocsp.clone());
    }
    let mut cfg = Config12::new(vec![credential]);
    if !s.suites.is_empty() {
        cfg.cipher_suites = s
            .suites
            .iter()
            .filter(|c| !(0x1301..=0x1305).contains(*c))
            .map(|c| Suite12(*c))
            .collect();
    }
    if !s.groups.is_empty() {
        // The RFC 7919 groups are TLS 1.3 only (RFC 10015 forbids finite-field DH in TLS 1.2); secp521r1 serves both.
        let g12: Vec<Group12> = s
            .groups
            .iter()
            .filter(|g| !is_tls13_only_group(**g))
            .map(|g| Group12(*g))
            .collect();
        if g12.is_empty() {
            return Err(
                "--groups lists only finite-field and ML-KEM groups, which TLS 1.2 may not use (RFC 10015)"
                    .into(),
            );
        }
        cfg.groups = g12;
    }
    cfg.tls13_capable = s.max13;
    cfg.client_auth = s.client_auth.clone();
    let (verifier, seen) = client_verifier(s);
    let mut server = Server12::new(cfg, Box::new(random::fail_closed().0))
        .map_err(|e| format!("TLS 1.2 server: {e:?}"))?
        .with_client_authenticator(verifier);
    if s.resume {
        let now = crate::common::now_unix_ms();
        server = server.with_resumption(Resumption12 {
            cache: Some(s.cache.clone()),
            ticket_key: Some(TicketKey::new(s.ticket_key)),
            now_ms: now,
            ..Resumption12::default()
        });
        server.set_time(now);
    }
    Ok((server, seen))
}

/// Runs `listen`; the return value is the exit code.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    match run_inner(args, &out) {
        Ok(code) => code,
        Err((code, msg)) => {
            out.error(&msg);
            out.event(&Json::obj(vec![
                ("event", Json::str("result")),
                (
                    "outcome",
                    Json::str(if code == exit::USAGE {
                        "usage"
                    } else {
                        "error"
                    }),
                ),
                ("exit_code", Json::UInt(code as u64)),
                ("error", Json::str(msg)),
            ]));
            code
        }
    }
}

fn run_inner(args: &Args, out: &Out) -> Result<i32, (i32, String)> {
    let usage = |m: String| (exit::USAGE, m);
    let port: u16 = args.positionals[0].parse().map_err(|_| {
        usage(format!(
            "`{}` is not a port number (0 picks a free one)",
            args.positionals[0]
        ))
    })?;
    let cert_path = args
        .value("cert")
        .ok_or_else(|| usage("--cert is required".into()))?;
    let key_path = args
        .value("key")
        .ok_or_else(|| usage("--key is required".into()))?;
    let cert_text = std::fs::read_to_string(cert_path)
        .map_err(|e| usage(format!("--cert {cert_path}: {e}")))?;
    let key_text =
        std::fs::read_to_string(key_path).map_err(|e| usage(format!("--key {key_path}: {e}")))?;
    let chain =
        certs::load_chain(&cert_text).map_err(|e| usage(format!("--cert {cert_path}: {e}")))?;
    certs::load_private_key(&key_text).map_err(|e| usage(format!("--key {key_path}: {e}")))?;
    // An optional client certificate is outside the profile; the rest the preset fixes.
    cnsa2_excludes(
        args,
        &[
            "min-version",
            "max-version",
            "suites",
            "groups",
            "request-client-cert",
        ],
    )
    .map_err(usage)?;
    let cnsa2 = args.flag("cnsa2");
    let mldsa = certs::mldsa_set(&key_text);
    if cnsa2 && mldsa != Some(tlskit::mldsa::ParameterSet::MlDsa87) {
        return Err(usage("--cnsa2 needs an ML-DSA-87 --key".into()));
    }
    let (mut floor, ceiling) = version_range(args).map_err(usage)?;
    // ML-DSA signs TLS 1.3 only: without a version flag that narrows the range, with one it is a contradiction.
    let external_psk = args
        .value("external-psk-file")
        .map(|p| load_external_psk(p, cnsa2))
        .transpose()
        .map_err(usage)?;
    if external_psk.is_some() {
        if ceiling < tlskit::tls::ProtocolVersion::Tls13
            || (args.value("min-version").is_some() && floor < tlskit::tls::ProtocolVersion::Tls13)
        {
            return Err(usage("--external-psk-file serves TLS 1.3 only".into()));
        }
        floor = tlskit::tls::ProtocolVersion::Tls13;
    }
    if cnsa2 || mldsa.is_some() {
        if ceiling < tlskit::tls::ProtocolVersion::Tls13
            || (args.value("min-version").is_some() && floor < tlskit::tls::ProtocolVersion::Tls13)
        {
            return Err(usage("an ML-DSA --key serves TLS 1.3 only".into()));
        }
        floor = tlskit::tls::ProtocolVersion::Tls13;
    }
    let groups = groups(args).map_err(usage)?.unwrap_or_default();
    if !groups.is_empty()
        && groups.iter().all(|g| is_tls13_only_group(*g))
        && ceiling < tlskit::tls::ProtocolVersion::Tls13
    {
        return Err(usage(
            "--groups lists only finite-field and ML-KEM groups, which are TLS 1.3 only (RFC 10015): raise --max-version to 1.3"
                .into(),
        ));
    }
    let ocsp = args
        .value("ocsp-file")
        .map(|p| std::fs::read(p).map_err(|e| usage(format!("--ocsp-file {p}: {e}"))))
        .transpose()?;
    if ocsp.as_ref().is_some_and(Vec::is_empty) {
        return Err(usage("--ocsp-file: the file is empty".into()));
    }
    // A server with an ML-DSA key also verifies ML-DSA client certificates; no other listener asks for them.
    let request = |c: ClientAuthConfig| {
        let mut c = client_auth(c);
        if mldsa.is_some() {
            c.signature_algorithms.splice(
                0..0,
                [
                    SignatureScheme::MLDSA87,
                    SignatureScheme::MLDSA65,
                    SignatureScheme::MLDSA44,
                ],
            );
        }
        c
    };
    let setup = Setup {
        external_psk,
        cnsa2,
        ocsp,
        chain,
        cert_text,
        key_text,
        min12: floor <= tlskit::tls::ProtocolVersion::Tls12,
        max13: ceiling >= tlskit::tls::ProtocolVersion::Tls13,
        suites: suites(args).map_err(usage)?.unwrap_or_default(),
        groups,
        alpn: args
            .value("alpn")
            .map(|t| csv(t).map(|v| v.into_iter().map(String::into_bytes).collect::<Vec<_>>()))
            .transpose()
            .map_err(usage)?
            .unwrap_or_default(),
        resume: !args.flag("no-resume"),
        ticket_key: {
            let mut k = [0u8; 32];
            tlskit_io::os::fill_random(&mut k).map_err(|e| (exit::IO, format!("{e}")))?;
            k
        },
        cache: LockedCache12::new(64).handle(),
        ledger: LockedLedger::new(256).handle(),
        client_auth: match (
            args.flag("require-client-cert"),
            args.flag("request-client-cert"),
        ) {
            (true, _) => Some(request(ClientAuthConfig::required())),
            (false, true) => Some(request(ClientAuthConfig::optional())),
            (false, false) => None,
        },
        client_pins: args
            .value("client-pin")
            .map(|t| csv(t).and_then(|v| v.iter().map(|p| crate::trust::parse_pin(p)).collect()))
            .transpose()
            .map_err(usage)?
            .unwrap_or_default(),
    };
    if args.value("client-pin").is_some() && setup.client_auth.is_none() {
        return Err(usage(
            "--client-pin needs --request-client-cert or --require-client-cert".into(),
        ));
    }
    let _ = &setup.cert_text;
    let timeout = Duration::from_secs(timeout_secs(args).map_err(usage)?);
    let bind = args.value("bind").unwrap_or("127.0.0.1");
    let listener = TcpListener::bind((bind, port))
        .map_err(|e| (exit::IO, format!("cannot bind {bind}:{port}: {e}")))?;
    let local = listener
        .local_addr()
        .map_err(|e| (exit::IO, e.to_string()))?;
    out.always(&format!(
        "listening on {local}  (test peer, not hardened: lab use only)"
    ));
    if setup.external_psk.is_some() {
        out.info(
            "  every client must use the external PSK together with the certificate (RFC 9973)",
        );
    }
    out.event(&Json::obj(vec![
        ("event", Json::str("listening")),
        ("address", Json::str(local.to_string())),
    ]));
    let reply = args.value("reply").map(|r| r.as_bytes().to_vec());
    let once = args.flag("once");
    loop {
        let (stream, peer) = match listener.accept() {
            Ok(x) => x,
            Err(e) => {
                out.error(&format!("accept: {e}"));
                continue;
            }
        };
        let r = serve(
            stream,
            &setup,
            reply.as_deref(),
            timeout,
            out,
            &peer.to_string(),
        );
        if let Err(m) = &r {
            out.info(&format!("  {peer}: {m}"));
            out.event(&Json::obj(vec![
                ("event", Json::str("connection_failed")),
                ("peer", Json::str(peer.to_string())),
                ("error", Json::str(m.clone())),
            ]));
        }
        if once {
            return Ok(if r.is_ok() { exit::OK } else { exit::FAILURE });
        }
    }
}

fn serve(
    mut stream: TcpStream,
    setup: &Setup,
    reply: Option<&[u8]>,
    timeout: Duration,
    out: &Out,
    peer: &str,
) -> Result<(), String> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let which = loop {
        match peek_client_hello(&buf) {
            Peek::NeedMore => {}
            p => break p,
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("reading the ClientHello: {e}"))?;
        if n == 0 {
            return Err("closed before a ClientHello".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 70_000 {
            return Err("ClientHello too large".into());
        }
    };
    let use13 = match which {
        Peek::Tls13 if setup.max13 => true,
        Peek::Tls13 | Peek::Tls12 if setup.min12 => false,
        Peek::NotHello => return Err("the first message is not a ClientHello".into()),
        _ => {
            // protocol_version, fatal, in a plaintext record (RFC 9846 describes it for a version mismatch).
            use std::io::Write;
            let _ = stream.write_all(&[21, 3, 3, 0, 2, 2, tlskit::Alert::ProtocolVersion.to_u8()]);
            return Err(
                "the client offers no version this listener serves (protocol_version sent)".into(),
            );
        }
    };
    if use13 {
        let (engine, seen) = build13(setup)?;
        talk(engine, &seen, stream, &buf, reply, timeout, out, peer)
    } else {
        let (engine, seen) = build12(setup)?;
        talk(engine, &seen, stream, &buf, reply, timeout, out, peer)
    }
}

#[allow(clippy::too_many_arguments)]
fn talk<E: StreamEngine>(
    mut engine: E,
    seen: &SeenClient,
    stream: TcpStream,
    first: &[u8],
    reply: Option<&[u8]>,
    timeout: Duration,
    out: &Out,
    peer: &str,
) -> Result<(), String> {
    let clock = MonotonicClock::new();
    let early = engine.handle_input(first, clock.now_ms());
    let mut d = TcpDriver::new(engine, stream, clock).map_err(|e| e.to_string())?;
    if let Err(e) = early {
        // The alert the engine queued goes out with the next driver call.
        let _ = d.next_event(Duration::from_millis(1));
        return Err(format!("handshake refused: {e:?}"));
    }
    d.handshake(timeout)
        .map_err(|e| format!("handshake failed: {e}"))?;
    let client = seen.lock().ok().and_then(|s| s.clone());
    out.info(&format!("  {peer}: handshake complete"));
    if let Some(c) = &client {
        out.info(&format!("  {peer}: client certificate {c}"));
    }
    out.event(&Json::obj(vec![
        ("event", Json::str("handshake")),
        ("peer", Json::str(peer)),
        ("client_certificate", Json::opt_str(client)),
    ]));
    let _ = names::hex;
    loop {
        match d.recv(timeout) {
            Ok(Some(data)) => {
                let answer = reply.map_or_else(|| data.clone(), <[u8]>::to_vec);
                d.send(&answer).map_err(|e| e.to_string())?;
                if reply.is_some() {
                    let _ = d.close();
                    return Ok(());
                }
            }
            Ok(None) => {
                let _ = d.close();
                return Ok(());
            }
            Err(e) => return Err(format!("{e}")),
        }
    }
}
