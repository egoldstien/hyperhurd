//! Helpers the network commands share: host and port parsing, the version, suite, group and trust flags, the facade
//! configuration, and the classification of a failure into an exit code.

use std::time::{SystemTime, UNIX_EPOCH};

use tlskit::record::RecordVersionPolicy;
use tlskit::resume::{ExternalPsk, KdfHash};
use tlskit::tls::{Config, ConfigError, ExtendedMainSecret, ProtocolVersion, SessionStoreHandle};
use tlskit_io::DriveError;

use crate::args::{Args, Flag};
use crate::json::Json;
use crate::names;
use crate::out::exit;
use crate::trust::{AuthRecord, Trust, parse_pin};

/// The flags every client command shares.
#[must_use]
pub fn client_flags() -> Vec<Flag> {
    vec![
        Flag {
            name: "sni",
            value: Some("NAME"),
            help: "server name to send and to show (default: HOST, not sent for an IP literal)",
        },
        Flag {
            name: "alpn",
            value: Some("a,b"),
            help: "ALPN protocols to offer, in order",
        },
        Flag {
            name: "ocsp",
            value: None,
            help: "ask the server to staple an OCSP response (status_request, RFC 6066 section 8); its size is shown and it is NOT validated (the tool parses no OCSP response)",
        },
        Flag {
            name: "min-version",
            value: Some("1.2|1.3"),
            help: "lowest protocol version (default 1.2)",
        },
        Flag {
            name: "max-version",
            value: Some("1.2|1.3"),
            help: "highest protocol version (default 1.3; 1.0 or 1.1 only with --legacy-tls)",
        },
        Flag {
            name: "legacy-tls",
            value: Some("1.0|1.1"),
            help: "ALSO accept TLS 1.0 or 1.1, down to this version (RFC 8996: MUST NOT be used; for peers that cannot do better; excludes --min-version; adds the AES-CBC-SHA ECDHE suites after the default ones; the extended main secret is then optional for those versions)",
        },
        Flag {
            name: "fallback-scsv",
            value: None,
            help: "add TLS_FALLBACK_SCSV to the hello (RFC 7507 section 4: for a retry at a lower version; needs --max-version 1.2 or lower)",
        },
        Flag {
            name: "suites",
            value: Some("a,b"),
            help: "cipher suites by name or 0xNNNN (default: the AEAD suites)",
        },
        Flag {
            name: "groups",
            value: Some("a,b"),
            help: "key exchange groups: x25519, secp256r1, secp384r1, secp521r1, ffdhe2048..ffdhe8192, mlkem512, mlkem768, mlkem1024 (draft-ietf-tls-mlkem, a work in progress), x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024 (RFC 10024); the ffdhe and ML-KEM groups are for TLS 1.3 only and in no default (default: x25519, secp256r1, secp384r1)",
        },
        Flag {
            name: "sigalgs",
            value: Some("a,b"),
            help: "signature schemes to offer, by name: rsa_pkcs1_sha256/384/512, ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512, rsa_pss_rsae_sha256/384/512, rsa_pss_pss_sha256/384/512 (default: the crate's list, which has no ecdsa_secp521r1_sha512 and no rsa_pss_pss_*)",
        },
        Flag {
            name: "ems",
            value: Some("required|offered|off"),
            help: "TLS 1.2 extended main secret policy (default required)",
        },
        Flag {
            name: "record-versions",
            value: Some("strict|lenient"),
            help: "how strictly record version fields are checked (default strict)",
        },
        Flag {
            name: "timeout",
            value: Some("SECONDS"),
            help: "limit for connecting, the handshake and waiting for data (default 10)",
        },
        Flag {
            name: "json",
            value: None,
            help: "write JSON lines (events and a final result) on stdout instead of the report",
        },
        Flag {
            name: "quiet",
            value: None,
            help: "no handshake report (warnings and errors are still printed)",
        },
    ]
}

/// The trust flags of `connect` and `dtls connect`.
#[must_use]
pub fn trust_flags() -> Vec<Flag> {
    vec![
        Flag {
            name: "pin",
            value: Some("PIN[,PIN]"),
            help: "accept a leaf matching `sha256:<hex>` (certificate) or `spki-sha256:<hex>` (public key)",
        },
        Flag {
            name: "insecure",
            value: None,
            help: "accept ANY chain (lab use only; warns loudly and shows the fingerprints)",
        },
    ]
}

/// The help of `--cnsa2`.
pub const CNSA2_FLAG: Flag = Flag {
    name: "cnsa2",
    value: None,
    help: "the CNSA 2.0 profile (draft-becker-cnsa2-tls-profile, a work in progress): TLS 1.3, TLS_AES_256_GCM_SHA384, MLKEM1024 and mldsa87 only, ML-DSA-87 keys, no early data; excludes the flags that would change any of that. The certificate chain and revocation status are NOT checked against the profile",
};

/// The help of `--external-psk-file`.
pub const EXTERNAL_PSK_FLAG: Flag = Flag {
    name: "external-psk-file",
    value: Some("PATH"),
    help: "use the external PSK in PATH together with certificates (RFC 9973, TLS 1.3 only), required: no handshake without it. The file has one line `IDENTITY HEXKEY [sha256|sha384]`, blank and `#` lines aside (default sha256, with --cnsa2 sha384); the key is at least 16 octets (32 with --cnsa2) and is never taken from the command line",
};

/// Reads the file of `--external-psk-file`.
///
/// # Errors
///
/// A file that cannot be read or is not one PSK line; a key that is not hex or is too short; under `cnsa2` another hash
/// than SHA-384. The message never carries the key.
pub fn load_external_psk(path: &str, cnsa2: bool) -> Result<ExternalPsk, String> {
    let bad = |why: &str| format!("--external-psk-file {path}: {why}");
    let text = std::fs::read_to_string(path).map_err(|e| bad(&e.to_string()))?;
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Err(bad(
            "expected exactly one line `IDENTITY HEXKEY [sha256|sha384]`",
        ));
    };
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (identity, hex, hash) = match fields.as_slice() {
        [i, k] => (*i, *k, None),
        [i, k, h] => (*i, *k, Some(*h)),
        _ => return Err(bad("expected `IDENTITY HEXKEY [sha256|sha384]`")),
    };
    let hash = match hash {
        None if cnsa2 => KdfHash::Sha384,
        None => KdfHash::Sha256,
        Some("sha256") => KdfHash::Sha256,
        Some("sha384") => KdfHash::Sha384,
        Some(_) => return Err(bad("the hash is sha256 or sha384")),
    };
    if cnsa2 && hash != KdfHash::Sha384 {
        return Err(bad("--cnsa2 needs a sha384 key"));
    }
    let digit = |b: u8| (b as char).to_digit(16);
    let key: Option<Vec<u8>> = if hex.len() % 2 == 0 {
        hex.as_bytes()
            .chunks(2)
            .map(|p| Some((digit(p[0])? * 16 + digit(p[1])?) as u8))
            .collect()
    } else {
        None
    };
    let Some(key) = key else {
        return Err(bad("the key is not an even number of hex digits"));
    };
    let least = if cnsa2 {
        tlskit::cnsa2::MIN_EXTERNAL_PSK_LEN
    } else {
        16
    };
    if key.len() < least {
        return Err(bad(&format!("the key is at least {least} octets")));
    }
    ExternalPsk::new(identity.as_bytes(), &key, hash).map_err(|_| bad("unusable identity or key"))
}

/// Refuses the flags that `--cnsa2` fixes or that would weaken it.
///
/// # Errors
///
/// `--cnsa2` with one of `excluded`.
pub fn cnsa2_excludes(args: &Args, excluded: &[&str]) -> Result<(), String> {
    if !args.flag("cnsa2") {
        return Ok(());
    }
    match excluded
        .iter()
        .find(|n| args.flag(n) || args.value(n).is_some())
    {
        Some(n) => Err(format!("--cnsa2 and --{n} exclude each other")),
        None => Ok(()),
    }
}

/// `HOST:PORT`, `[v6]:PORT` or `v4:PORT` split into host and port. An IPv6 address must be in brackets: without them
/// the colons cannot be told from the port's (`fe80::1` is not a host `fe80:` and a port `1`).
///
/// # Errors
///
/// No port, a port that is not 1 to 65535, an empty host, an unbracketed IPv6 address, or brackets around something
/// that is not an IPv6 address.
pub fn split_host_port(s: &str) -> Result<(String, u16), String> {
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("`{s}` is not HOST:PORT"))?;
    let host = if let Some(inner) = host.strip_prefix('[') {
        let inner = inner
            .strip_suffix(']')
            .ok_or_else(|| format!("`{s}`: the bracket is not closed before the port"))?;
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("`{s}`: only an IPv6 address goes in brackets"));
        }
        inner
    } else if host.contains(':') {
        return Err(format!(
            "`{s}`: an IPv6 address needs brackets, as in [::1]:443"
        ));
    } else {
        host
    };
    if host.is_empty() {
        return Err(format!("`{s}` has an empty host"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("`{port}` is not a port number"))?;
    if port == 0 {
        return Err("port 0 is not connectable".to_owned());
    }
    Ok((host.to_owned(), port))
}

/// Whether `name` is an IPv4 dotted quad or contains a colon (an IPv6 literal).
#[must_use]
pub fn is_ip_literal(name: &str) -> bool {
    name.parse::<std::net::IpAddr>().is_ok() || name.contains(':')
}

/// A comma-separated list, empty items refused.
///
/// # Errors
///
/// An empty item.
pub fn csv(text: &str) -> Result<Vec<String>, String> {
    let v: Vec<String> = text.split(',').map(|s| s.trim().to_owned()).collect();
    if v.iter().any(String::is_empty) {
        return Err(format!("`{text}` has an empty list item"));
    }
    Ok(v)
}

fn version(text: &str, flag: &str, legacy: bool) -> Result<ProtocolVersion, String> {
    match text {
        "1.0" | "1.1" if !legacy => Err(format!(
            "--{flag}: TLS {text} is refused unless --legacy-tls is given (RFC 8996: MUST NOT be used)"
        )),
        "1.0" => Ok(ProtocolVersion::Tls10),
        "1.1" => Ok(ProtocolVersion::Tls11),
        "1.2" => Ok(ProtocolVersion::Tls12),
        "1.3" => Ok(ProtocolVersion::Tls13),
        _ => Err(format!("--{flag}: `{text}` is not 1.2 or 1.3")),
    }
}

/// The floor of `--legacy-tls`: TLS 1.0 or TLS 1.1.
///
/// # Errors
///
/// Any other value, or `--min-version` as well.
pub fn legacy_floor(args: &Args) -> Result<Option<ProtocolVersion>, String> {
    let Some(v) = args.value("legacy-tls") else {
        return Ok(None);
    };
    if args.value("min-version").is_some() {
        return Err("--legacy-tls sets the lowest version: it excludes --min-version".to_owned());
    }
    match v {
        "1.0" => Ok(Some(ProtocolVersion::Tls10)),
        "1.1" => Ok(Some(ProtocolVersion::Tls11)),
        _ => Err(format!("--legacy-tls: `{v}` is not 1.0 or 1.1")),
    }
}

/// The version range of `--min-version` and `--max-version`.
///
/// # Errors
///
/// A bad version, or a floor above the ceiling.
pub fn version_range(args: &Args) -> Result<(ProtocolVersion, ProtocolVersion), String> {
    let legacy = legacy_floor(args)?;
    let floor = args
        .value("min-version")
        .map(|v| version(v, "min-version", false))
        .transpose()?
        .or(legacy);
    let ceiling = args
        .value("max-version")
        .map(|v| version(v, "max-version", legacy.is_some()))
        .transpose()?;
    let (f, c) = (
        floor.unwrap_or(ProtocolVersion::Tls12),
        ceiling.unwrap_or(ProtocolVersion::Tls13),
    );
    if f > c {
        return Err("--min-version is above --max-version".to_owned());
    }
    Ok((f, c))
}

/// The trust mode of `--pin` and `--insecure`.
///
/// # Errors
///
/// Both flags given, or a bad pin.
pub fn trust_mode(args: &Args) -> Result<Trust, String> {
    match (args.value("pin"), args.flag("insecure")) {
        (Some(_), true) => Err("--pin and --insecure exclude each other".to_owned()),
        (None, true) => Ok(Trust::Insecure),
        (Some(p), false) => Ok(Trust::Pins(
            csv(p)?
                .iter()
                .map(|x| parse_pin(x))
                .collect::<Result<_, _>>()?,
        )),
        (None, false) => Ok(Trust::Refuse),
    }
}

/// The group list of `--groups`, or the default.
///
/// # Errors
///
/// An unknown group name.
pub fn groups(args: &Args) -> Result<Option<Vec<u16>>, String> {
    args.value("groups")
        .map(|t| {
            csv(t)?
                .iter()
                .map(|n| {
                    names::group_from_name(n).ok_or_else(|| {
                        format!("--groups: unknown group `{n}` (x25519, secp256r1, secp384r1, secp521r1, ffdhe2048 to ffdhe8192, mlkem512, mlkem768, mlkem1024, x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024)")
                    })
                })
                .collect()
        })
        .transpose()
}

/// The suite list of `--suites`.
///
/// # Errors
///
/// An unknown suite.
pub fn suites(args: &Args) -> Result<Option<Vec<u16>>, String> {
    args.value("suites")
        .map(|t| {
            csv(t)?
                .iter()
                .map(|n| {
                    names::suite_from_text(n).ok_or_else(|| {
                        format!("--suites: unknown suite `{n}` (see `tlskit connect --help`; names like TLS_AES_128_GCM_SHA256 or 0x1301)")
                    })
                })
                .collect()
        })
        .transpose()
}

/// The scheme list of `--sigalgs`.
///
/// # Errors
///
/// An unknown scheme.
pub fn sigalgs(args: &Args) -> Result<Option<Vec<u16>>, String> {
    args.value("sigalgs")
        .map(|t| {
            csv(t)?
                .iter()
                .map(|n| {
                    names::scheme_from_name(n)
                        .ok_or_else(|| format!("--sigalgs: unknown scheme `{n}`"))
                })
                .collect()
        })
        .transpose()
}

/// The EMS policy.
///
/// # Errors
///
/// An unknown policy.
pub fn ems(args: &Args) -> Result<ExtendedMainSecret, String> {
    match args.value("ems") {
        None | Some("required") => Ok(ExtendedMainSecret::Required),
        Some("offered") => Ok(ExtendedMainSecret::OfferedAndTolerated),
        Some("off") => Ok(ExtendedMainSecret::Off),
        Some(o) => Err(format!("--ems: `{o}` is not required, offered or off")),
    }
}

/// The record version policy.
///
/// # Errors
///
/// An unknown policy.
pub fn record_versions(args: &Args) -> Result<RecordVersionPolicy, String> {
    match args.value("record-versions") {
        None | Some("strict") => Ok(RecordVersionPolicy::Strict),
        Some("lenient") => Ok(RecordVersionPolicy::Lenient),
        Some(o) => Err(format!("--record-versions: `{o}` is not strict or lenient")),
    }
}

/// `--timeout` in seconds, default 10, at most a day.
///
/// # Errors
///
/// Not a number, or zero.
pub fn timeout_secs(args: &Args) -> Result<u64, String> {
    match args.number("timeout").map_err(|e| e.0)? {
        None => Ok(10),
        Some(0) => Err("--timeout must be at least 1".to_owned()),
        Some(n) if n > 86_400 => Err("--timeout is longer than a day".to_owned()),
        Some(n) => Ok(n),
    }
}

/// The settings every client command builds a facade [`Config`] from.
#[derive(Clone, Debug)]
pub struct ClientSettings {
    /// The name for SNI and display.
    pub server_name: String,
    /// ALPN protocols.
    pub alpn: Vec<Vec<u8>>,
    /// Lowest version.
    pub floor: ProtocolVersion,
    /// Highest version.
    pub ceiling: ProtocolVersion,
    /// Cipher suites (empty: the default for the range).
    pub suites: Vec<u16>,
    /// Groups (empty: the default).
    pub groups: Vec<u16>,
    /// Signature schemes (empty: the default).
    pub sigalgs: Vec<u16>,
    /// EMS policy.
    pub ems: ExtendedMainSecret,
    /// Record version policy.
    pub record_versions: RecordVersionPolicy,
    /// Offer `post_handshake_auth` (TLS 1.3): a server may then ask for a client certificate after the handshake.
    pub post_handshake_auth: bool,
    /// `--legacy-tls`: the floor of an explicit opt-in to TLS 1.0 or 1.1 (RFC 8996: MUST NOT be used).
    pub legacy_floor: Option<ProtocolVersion>,
    /// `--fallback-scsv`: add `TLS_FALLBACK_SCSV` (RFC 7507 section 4).
    pub fallback_scsv: bool,
    /// `--ocsp`: send `status_request` (RFC 6066 section 8).
    pub ocsp: bool,
    /// `--cnsa2`: the preset of [`tlskit::tls::Config::cnsa2`]; the version, suite, group and scheme settings above are
    /// then not used.
    pub cnsa2: bool,
    /// `--external-psk-file`: used together with certificates (RFC 9973).
    pub external_psk: Option<ExternalPsk>,
}

impl ClientSettings {
    /// Reads the shared flags; `host` is the default server name.
    ///
    /// # Errors
    ///
    /// Any flag value that does not parse.
    pub fn from_args(args: &Args, host: &str) -> Result<Self, String> {
        let (mut floor, mut ceiling) = version_range(args)?;
        let suites = suites(args)?.unwrap_or_default();
        // A suite list that only fits one version narrows the range unless the user chose one (an explicit legacy
        // floor is a choice).
        if !suites.is_empty()
            && args.value("min-version").is_none()
            && args.value("max-version").is_none()
            && args.value("legacy-tls").is_none()
        {
            let has13 = suites.iter().any(|s| (0x1301..=0x1305).contains(s));
            let has12 = suites.iter().any(|s| !(0x1301..=0x1305).contains(s));
            if has13 && !has12 {
                floor = ProtocolVersion::Tls13;
            } else if has12 && !has13 {
                ceiling = ProtocolVersion::Tls12;
            }
        }
        let external_psk = args
            .value("external-psk-file")
            .map(|p| load_external_psk(p, args.flag("cnsa2")))
            .transpose()?;
        // RFC 9973 is TLS 1.3 only: the range narrows unless the user chose one.
        if external_psk.is_some()
            && args.value("min-version").is_none()
            && args.value("legacy-tls").is_none()
        {
            floor = ProtocolVersion::Tls13;
        }
        Ok(Self {
            external_psk,
            server_name: args.value("sni").unwrap_or(host).to_owned(),
            alpn: args
                .value("alpn")
                .map(|t| csv(t).map(|v| v.into_iter().map(String::into_bytes).collect()))
                .transpose()?
                .unwrap_or_default(),
            floor,
            ceiling,
            suites,
            groups: groups(args)?.unwrap_or_default(),
            sigalgs: sigalgs(args)?.unwrap_or_default(),
            ems: ems(args)?,
            record_versions: record_versions(args)?,
            post_handshake_auth: args.flag("post-handshake-auth"),
            legacy_floor: legacy_floor(args)?,
            fallback_scsv: args.flag("fallback-scsv"),
            ocsp: args.flag("ocsp"),
            cnsa2: args.flag("cnsa2"),
        })
    }

    /// Builds the facade configuration.
    ///
    /// # Errors
    ///
    /// The configuration the crate refuses, with its reason in words.
    pub fn config(&self) -> Result<Config, String> {
        self.build_config(None)
    }

    /// As [`ClientSettings::config`] with resumption switched on over `store`.
    ///
    /// # Errors
    ///
    /// As [`ClientSettings::config`].
    pub fn config_resuming(&self, store: SessionStoreHandle) -> Result<Config, String> {
        self.build_config(Some(store))
    }

    fn build_config(&self, store: Option<SessionStoreHandle>) -> Result<Config, String> {
        if self.cnsa2 {
            let mut p = Config::cnsa2();
            p.server_name = Some(self.server_name.clone());
            p.alpn.clone_from(&self.alpn);
            p.session_store = store;
            p.record_version_policy = self.record_versions;
            p.post_handshake_auth = self.post_handshake_auth;
            p.request_certificate_status = self.ocsp;
            p.external_psks_with_certificate = self.external_psk.iter().cloned().collect();
            return p
                .build()
                .map_err(|e| format!("the offer is not valid: {e}"));
        }
        let mut b = Config::builder();
        // The legacy opt-in first: it appends the CBC suites to the default list and sets the legacy extended main
        // secret policy; an explicit `--suites` list below replaces the list as a whole.
        if let Some(f) = self.legacy_floor {
            b = b.with_legacy_tls(f);
        }
        b.resumption = store.is_some();
        b.session_store = store;
        b.floor = self.floor;
        b.ceiling = self.ceiling;
        if self.suites.is_empty() {
            b.cipher_suites.retain(|s| {
                let is13 = (0x1301..=0x1305).contains(s);
                (is13 && self.ceiling >= ProtocolVersion::Tls13)
                    || (!is13 && self.floor <= ProtocolVersion::Tls12)
            });
        } else {
            b.cipher_suites.clone_from(&self.suites);
        }
        if !self.groups.is_empty() {
            b.groups.clone_from(&self.groups);
        }
        if !self.sigalgs.is_empty() {
            b.signature_schemes = self
                .sigalgs
                .iter()
                .map(|s| tlskit::auth::SignatureScheme(*s))
                .collect();
        }
        b.server_name = Some(self.server_name.clone());
        b.alpn.clone_from(&self.alpn);
        b.extended_main_secret = self.ems;
        b.record_version_policy = self.record_versions;
        b.post_handshake_auth = self.post_handshake_auth;
        b.fallback_scsv = self.fallback_scsv;
        b.request_certificate_status = self.ocsp;
        b.external_psks_with_certificate = self.external_psk.iter().cloned().collect();
        b.build().map_err(|e: ConfigError| match e {
            ConfigError::NoSuiteForVersion(v) => format!(
                "no cipher suite for {v:?} in --suites: add one, or narrow --min-version/--max-version"
            ),
            ConfigError::FallbackScsvAtHighestVersion => {
                "--fallback-scsv is for a retry at a lower version (RFC 7507 section 4: a hello at the highest version MUST NOT carry it): add --max-version 1.2 or lower".to_owned()
            }
            other => format!("the offer is not valid: {other}"),
        })
    }
}

/// Unix time in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A failure of a run, ready to print and to exit with.
#[derive(Clone, Debug)]
pub struct Failure {
    /// The exit code.
    pub code: i32,
    /// A stable machine word: `trust_failure`, `alert_received`, `protocol_error`, `closed_during_handshake`,
    /// `io_error`, `timeout`, `truncated_close`, `usage`.
    pub kind: &'static str,
    /// The message.
    pub message: String,
    /// The alert involved (received, or the one the engine sent), `name(number)`.
    pub alert: Option<String>,
}

impl Failure {
    /// A usage error.
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            code: exit::USAGE,
            kind: "usage",
            message: message.into(),
            alert: None,
        }
    }

    /// An I/O error.
    #[must_use]
    pub fn io(message: impl Into<String>) -> Self {
        Self {
            code: exit::IO,
            kind: "io_error",
            message: message.into(),
            alert: None,
        }
    }
}

/// Classifies a driver error. `handshake` is true while the handshake had not completed.
#[must_use]
pub fn classify(e: &DriveError, rec: &AuthRecord, handshake: bool) -> Failure {
    if handshake {
        if let Some(why) = &rec.trust_failure {
            return Failure {
                code: exit::TRUST,
                kind: "trust_failure",
                message: why.clone(),
                alert: None,
            };
        }
    }
    match e {
        DriveError::Io(err) => Failure::io(format!("I/O error: {err}")),
        DriveError::Timeout => Failure {
            code: exit::IO,
            kind: "timeout",
            message: if handshake {
                "timed out during the handshake"
            } else {
                "timed out"
            }
            .to_owned(),
            alert: None,
        },
        DriveError::AlertReceived(a) => Failure {
            code: exit::FAILURE,
            kind: "alert_received",
            message: format!("the peer sent a fatal alert: {}", names::alert_name(*a)),
            alert: Some(names::alert_name(*a)),
        },
        DriveError::Tls(err) => Failure {
            code: exit::FAILURE,
            kind: "protocol_error",
            message: format!("handshake or protocol failure: {err:?}"),
            alert: match err {
                tlskit::Error::Alert(a) => Some(names::alert_name(*a)),
                _ => None,
            },
        },
        DriveError::Truncated if handshake => Failure {
            code: exit::FAILURE,
            kind: "closed_during_handshake",
            message: "the peer closed the connection during the handshake".to_owned(),
            alert: None,
        },
        DriveError::Truncated => Failure {
            code: exit::TRUNCATED,
            kind: "truncated_close",
            message:
                "the peer closed the transport without close_notify: the data may be incomplete"
                    .to_owned(),
            alert: None,
        },
        DriveError::Closed => Failure {
            code: exit::FAILURE,
            kind: "closed_during_handshake",
            message: "the peer closed the connection (close_notify) during the handshake"
                .to_owned(),
            alert: None,
        },
        DriveError::AuthenticationNeeded => Failure {
            code: exit::FAILURE,
            kind: "protocol_error",
            message: "the verdict was deferred, which this tool never does".to_owned(),
            alert: None,
        },
    }
}

/// The JSON of a certificate chain, display only.
#[must_use]
pub fn chain_json(chain: &[Vec<u8>]) -> Json {
    Json::Arr(
        chain
            .iter()
            .enumerate()
            .map(|(i, der)| {
                let d = crate::certs::describe(der);
                let s = d.summary.as_ref();
                Json::obj(vec![
                    ("index", Json::UInt(i as u64)),
                    ("sha256", Json::str(names::hex(&d.sha256))),
                    (
                        "spki_sha256",
                        Json::opt_str(d.spki_sha256.map(|p| names::hex(&p))),
                    ),
                    ("subject", Json::opt_str(s.map(|s| s.subject.clone()))),
                    ("issuer", Json::opt_str(s.map(|s| s.issuer.clone()))),
                    ("not_before", Json::opt_str(s.map(|s| s.not_before.clone()))),
                    ("not_after", Json::opt_str(s.map(|s| s.not_after.clone()))),
                    ("serial", Json::opt_str(s.map(|s| s.serial_hex.clone()))),
                    ("public_key", Json::opt_str(s.map(|s| s.public_key.clone()))),
                    (
                        "sans",
                        Json::Arr(
                            s.map(|s| {
                                s.san
                                    .iter()
                                    .map(|e| match e {
                                        tlskit_pki::summary::SanEntry::Dns(d) => Json::str(d),
                                        tlskit_pki::summary::SanEntry::Ip(i) => {
                                            Json::str(i.to_string())
                                        }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default(),
                        ),
                    ),
                    ("display_only", Json::Bool(true)),
                ])
            })
            .collect(),
    )
}

/// The failure as the final JSON result.
#[must_use]
pub fn result_json(f: Option<&Failure>, extra: Vec<(&str, Json)>) -> Json {
    let mut v = vec![
        ("event", Json::str("result")),
        ("outcome", Json::str(f.map_or("ok", |f| f.kind))),
        ("exit_code", Json::UInt(f.map_or(0, |f| f.code as u64))),
        ("error", Json::opt_str(f.map(|f| f.message.clone()))),
        ("alert", Json::opt_str(f.and_then(|f| f.alert.clone()))),
    ];
    v.extend(extra);
    Json::obj(v)
}
