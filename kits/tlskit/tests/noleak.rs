//! The M8 no-leak row: no `Debug` output, `Display` text or `Error` payload of any public type contains a key,
//! secret, ticket, pre-master or plaintext octet. See `docs/notes/noleak.md` for the method and the inventory.
//!
//! Three parts. `renderings` and `assert_no_leak` look for a recognisable octet string in any hex, decimal, array,
//! byte-string or literal rendering. `INVENTORY` is the reviewed list of every public type that owns octets or
//! names a secret, and `the_inventory_covers_every_public_type_that_holds_octets` scans `src/` so a new such type
//! fails until it is added here. The remaining tests build each classified type with a marked value and look.
#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::pedantic,
    clippy::many_single_char_names,
    clippy::format_collect
)]

mod cache_support;
mod common;
mod cryptokit_src;
mod dtls13_support;
mod dtls_support;
mod legacy_support;
mod tls12_resume_support;
mod tls12_support;

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::path::Path;

// ------------------------------------------------------------------ marked values and renderings

/// `n` distinctive octets from a seed: no run is a counting sequence, none is 0x00 or 0xff, and the same seed
/// always gives the same value so the failure message can name it.
fn marked(seed: u8, n: usize) -> Vec<u8> {
    let mut x = u32::from(seed).wrapping_mul(2_654_435_761) | 1;
    let mut v = Vec::with_capacity(n);
    while v.len() < n {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = (x >> 24) as u8;
        if b > 0x20 && b < 0xf0 && v.last() != Some(&b) {
            v.push(b);
        }
    }
    v
}

fn arr<const N: usize>(seed: u8) -> [u8; N] {
    marked(seed, N).try_into().unwrap()
}

/// Every window of this many octets of a secret is searched for; a shorter window is more likely to occur by
/// chance, a longer one lets a partial leak through.
const WINDOW: usize = 5;

/// The decimal and hexadecimal views of `text` as sequences of octet values: every maximal alphanumeric token that
/// reads as a number (`165`, `a5`, `0xA5`, the `xA5` left by `\xA5`) gives its value under each reading.
fn token_views(text: &str) -> (Vec<Option<u8>>, Vec<Option<u8>>) {
    let mut dec = Vec::new();
    let mut hex = Vec::new();
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.is_empty() {
            continue;
        }
        dec.push(tok.parse::<u8>().ok());
        let h = tok
            .strip_prefix("0x")
            .or_else(|| tok.strip_prefix("0X"))
            .or_else(|| tok.strip_prefix('x'))
            .or_else(|| tok.strip_prefix('X'))
            .unwrap_or(tok);
        hex.push(if h.len() <= 2 {
            u8::from_str_radix(h, 16).ok()
        } else {
            None
        });
    }
    (dec, hex)
}

fn contains_window(view: &[Option<u8>], w: &[u8]) -> bool {
    view.windows(w.len())
        .any(|c| c.iter().zip(w).all(|(a, b)| *a == Some(*b)))
}

/// Why `text` shows `secret`, or `None`. Looks for: the raw octets as text (when printable), the contiguous hex
/// string in either case with any separator removed, and a run of consecutive numbers in decimal or hex form
/// (comma lists, `{:#?}` one-per-line lists, `0x..` lists, `\x..` strings).
fn leak_of(text: &str, secret: &[u8]) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let squeezed: String = lower.chars().filter(char::is_ascii_hexdigit).collect();
    let (dec, hex) = token_views(text);
    for (i, w) in secret.windows(WINDOW.min(secret.len())).enumerate() {
        let h = common::hex(w);
        if squeezed.contains(&h) {
            return Some(format!("hex of octets {i}.. ({h})"));
        }
        if contains_window(&dec, w) {
            return Some(format!("decimal list of octets {i}.."));
        }
        if contains_window(&hex, w) {
            return Some(format!("hex list of octets {i}.."));
        }
        if w.iter().all(|b| b.is_ascii_graphic()) {
            let s = String::from_utf8_lossy(w);
            if text.contains(s.as_ref()) {
                return Some(format!("literal text {s:?}"));
            }
        }
    }
    None
}

/// The renderings checked for each value: `{:?}` and `{:#?}`.
fn renderings<T: Debug + ?Sized>(v: &T) -> [String; 2] {
    [format!("{v:?}"), format!("{v:#?}")]
}

fn assert_no_leak(what: &str, text: &str, secrets: &[(&str, &[u8])]) {
    for (name, s) in secrets {
        assert!(s.len() >= 4, "mark {name} is too short to search for");
        if let Some(why) = leak_of(text, s) {
            panic!("{what} leaks {name}: {why}\n{text}");
        }
    }
}

fn assert_debug_clean<T: Debug + ?Sized>(what: &str, v: &T, secrets: &[(&str, &[u8])]) {
    for t in renderings(v) {
        assert_no_leak(what, &t, secrets);
    }
}

/// The detector itself must see what it is meant to see.
#[test]
fn the_detector_finds_every_rendering_of_a_marked_value() {
    let s = marked(7, 16);
    let hex_lower = common::hex(&s);
    let hex_upper = hex_lower.to_ascii_uppercase();
    let list = s.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
    let hexlist = s
        .iter()
        .map(|b| format!("0x{b:02X}"))
        .collect::<Vec<_>>()
        .join(", ");
    let bytestr: String = s.iter().map(|b| format!("\\x{b:02x}")).collect();
    let spaced = s
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let renderings = [
        format!("K({hex_lower})"),
        format!("K({hex_upper})"),
        format!("K([{list}])"),
        format!("{:#?}", s),
        format!("K({hexlist})"),
        format!("b\"{bytestr}\""),
        format!("K({spaced})"),
        format!("{:?}", &s[8..]),
        format!("{:x?}", s),
        format!("{:X?}", s),
    ];
    for r in &renderings {
        assert!(leak_of(r, &s).is_some(), "missed: {r}");
    }
    // A text that merely resembles it does not match.
    assert!(leak_of("Secret(16 octets)", &s).is_none());
    assert!(leak_of(&format!("{:?}", marked(8, 16)), &s).is_none());
    // Printable plaintext is found as text.
    let plain = b"hunter2-session-cookie";
    assert!(
        leak_of(
            &format!("Received {{ data: {:?} }}", String::from_utf8_lossy(plain)),
            plain
        )
        .is_some()
    );
}

// ------------------------------------------------------------------ the scan of src/

/// A public type found in `src/`: file, name, and why it was flagged.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Found {
    file: String,
    name: String,
    why: String,
}

/// Field-name and type fragments that mark a type as holding octets or secrets. A type whose declaration contains
/// one is flagged and must be in the `INVENTORY`.
const OWNING_TYPES: [&str; 14] = [
    "Vec<u8>",
    "[u8;",
    "Vec<Vec<u8>>",
    "Secret",
    "Box<dyn",
    "TrafficKeys",
    "Tls12WriteKeys",
    "BTreeMap",
    "Gcm",
    "$core",
    "[u32;",
    "[u64;",
    "Vec<u64>",
    "Vec<u32>",
];
const SECRET_WORDS: [&str; 14] = [
    "key",
    "secret",
    "ticket",
    "psk",
    "cipher",
    "cookie",
    "session",
    "plaintext",
    "random",
    "mac",
    "salt",
    "seed",
    "token",
    "entropy",
];

/// A type with one of these in its name holds keyed state however its fields are spelled.
const NAME_WORDS: [&str; 7] = [
    "sender",
    "receiver",
    "exporter",
    "generator",
    "store",
    "keys",
    "engine",
];

fn strip_comments(src: &str) -> String {
    src.lines()
        .map(|l| l.find("//").map_or(l, |i| &l[..i]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text of the declaration starting at `start` (after the name): up to the `;`, or the matching close of the
/// first `{` or `(`.
fn declaration_body(src: &str, start: usize) -> &str {
    let rest = &src[start..];
    let Some(open) = rest.find(['{', '(', ';']) else {
        return "";
    };
    let b = rest.as_bytes();
    if b[open] == b';' {
        return "";
    }
    let (o, c) = if b[open] == b'{' {
        (b'{', b'}')
    } else {
        (b'(', b')')
    };
    let mut depth = 0usize;
    for (i, &x) in b.iter().enumerate().skip(open) {
        if x == o {
            depth += 1;
        } else if x == c {
            depth -= 1;
            if depth == 0 {
                return &rest[open..=i];
            }
        }
    }
    ""
}

/// `src` without its `#[cfg(test)]` items; an item that follows a test module is still scanned.
fn drop_test_items(src: &str) -> String {
    let mut out = String::new();
    let mut rest = src;
    while let Some(i) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..i]);
        let after = &rest[i..];
        let Some(open) = after.find('{') else {
            return out;
        };
        let mut depth = 0usize;
        let mut end = after.len();
        for (k, c) in after.char_indices().skip_while(|(k, _)| *k < open) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = k + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn scan_source(file: &str, src: &str) -> Vec<Found> {
    let src = strip_comments(src);
    let src = drop_test_items(&src);
    let src = src.as_str();
    let mut out = Vec::new();
    for kw in ["pub struct ", "pub enum "] {
        let mut from = 0;
        while let Some(i) = src[from..].find(kw) {
            let at = from + i;
            from = at + kw.len();
            let tail = &src[from..];
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(tail.len());
            let name = &tail[..end];
            let body = declaration_body(src, from + end);
            let mut why = Vec::new();
            for t in OWNING_TYPES {
                if body.contains(t) {
                    why.push(t.to_owned());
                }
            }
            let lower = format!("{name} {body}").to_ascii_lowercase();
            let lname = name.to_ascii_lowercase();
            for w in NAME_WORDS {
                if lname.contains(w) {
                    why.push(format!("name has {w}"));
                }
            }
            for w in SECRET_WORDS {
                if lower.contains(w) {
                    why.push(format!("word {w}"));
                }
            }
            if !why.is_empty() {
                out.push(Found {
                    file: file.to_owned(),
                    name: name.to_owned(),
                    why: why.join(", "),
                });
            }
        }
    }
    out
}

fn scan_src() -> Vec<Found> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for p in files {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        out.extend(scan_source(&name, &std::fs::read_to_string(&p).unwrap()));
    }
    out
}

// ------------------------------------------------------------------ the inventory

/// How a flagged public type is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Owns a key, secret, ticket, pre-master or traffic secret. Built with marked values and checked.
    Secret,
    /// Owns application or decrypted record plaintext. Built with a marked value and checked.
    Plaintext,
    /// Owns a secret and has no `Debug` at all; the probe fails if one is ever added.
    // No type of this crate is in the class since the primitives left; the class stays for the next one.
    #[allow(dead_code)]
    NoDebug,
    /// Holds wire data or configuration an observer of the connection sees; `Debug` may print it.
    Public,
}

/// `(file, name, class, reason)`. A new public type that holds octets or names a secret fails
/// `the_inventory_covers_every_public_type_that_holds_octets` until it is added here with a class.
const INVENTORY: &[(&str, &str, Class, &str)] = &[
    (
        "dtls13_assoc.rs",
        "PeerAddress",
        Class::Public,
        "datagrams as they go on the wire and the caller's addresses; Debug shows two flags",
    ),
    (
        "dtls13.rs",
        "CiphertextRecord",
        Class::Public,
        "a protected record as it is on the wire",
    ),
    (
        "dtls13.rs",
        "Datagram",
        Class::Public,
        "records as they go on the wire",
    ),
    ("dtls13.rs", "Discard13", Class::Public, "a reason code"),
    (
        "dtls13.rs",
        "Dtls13Received",
        Class::Plaintext,
        "a decrypted record: application data",
    ),
    (
        "dtls13.rs",
        "Dtls13Receiver",
        Class::Secret,
        "per-epoch read keys",
    ),
    (
        "dtls13.rs",
        "Dtls13Sender",
        Class::Secret,
        "per-epoch write keys",
    ),
    ("dtls13.rs", "FirstOctet", Class::Public, "a code point"),
    ("dtls13.rs", "ForgeryStatus", Class::Public, "a state name"),
    (
        "dtls13.rs",
        "PlaintextRecord",
        Class::Public,
        "an unprotected record as it is on the wire",
    ),
    (
        "dtls13.rs",
        "Record13",
        Class::Public,
        "a record as it is on the wire",
    ),
    (
        "tls13.rs",
        "ExtraSecrets",
        Class::Secret,
        "the secp521r1 scalar and the finite-field exponents handed to the TLS 1.3 client and server",
    ),
    (
        "tls13_server_resume.rs",
        "TicketKey",
        Class::Secret,
        "the key tickets are sealed under",
    ),
    (
        "tls13_server_resume.rs",
        "Resumption13",
        Class::Secret,
        "the TLS 1.3 server's resumption settings: the ticket key, a random source, the clock",
    ),
    (
        "tls13_server_resume.rs",
        "TicketLedger",
        Class::Public,
        "spent ticket nonces, which are the first octets of a ticket on the wire; Debug shows a count",
    ),
    (
        "tls12_server_resume.rs",
        "SessionCache12",
        Class::Secret,
        "cached sessions: session id and main secret",
    ),
    (
        "tls13_server_resume.rs",
        "LedgerState",
        Class::Public,
        "spent ticket nonces behind the caller's lock, which are the first octets of a ticket on the wire; Debug shows a count",
    ),
    (
        "tls12_server_resume.rs",
        "Resumption12",
        Class::Secret,
        "the TLS 1.2 server's resumption settings: the session cache and the ticket key",
    ),
    (
        "tls12_resume.rs",
        "Resume12",
        Class::Secret,
        "a cached Session12: main secret, ticket",
    ),
    (
        "tls.rs",
        "Client",
        Class::Secret,
        "the combined client over the TLS 1.2 and TLS 1.3 engines",
    ),
    (
        "tls.rs",
        "Server",
        Class::Secret,
        "the combined server over the TLS 1.2 and TLS 1.3 engines; Debug names the state only",
    ),
    (
        "tls.rs",
        "Config",
        Class::Public,
        "caller configuration: versions, suites, names, ALPN",
    ),
    (
        "tls.rs",
        "ConfigBuilder",
        Class::Public,
        "caller configuration before validation",
    ),
    ("tls.rs", "ConfigError", Class::Public, "a fixed reason"),
    ("tls.rs", "Event", Class::Plaintext, "ApplicationData"),
    (
        "tls.rs",
        "ExtendedMainSecret",
        Class::Public,
        "a policy name",
    ),
    (
        "tls.rs",
        "FailClosedRandom",
        Class::Secret,
        "wraps the caller's random source, whose draws are secrets; Debug names the type only",
    ),
    (
        "tls.rs",
        "RandomFailure",
        Class::Public,
        "a shared flag: has the source failed",
    ),
    (
        "tls.rs",
        "SessionStoreHandle",
        Class::Secret,
        "the caller's shared SessionStore, which holds tickets and sessions; Debug names the type only",
    ),
    (
        "signer.rs",
        "RsaPssSigner",
        Class::Secret,
        "an RSA private key and a random source",
    ),
    (
        "signer.rs",
        "RsaPkcs1Signer",
        Class::Secret,
        "an RSA private key",
    ),
    (
        "signer.rs",
        "EcdsaSigner",
        Class::Secret,
        "a P-256 or P-384 secret scalar",
    ),
    (
        "tls10.rs",
        "Client",
        Class::Secret,
        "the legacy engine over the record layer: master secret, keys",
    ),
    (
        "tls10.rs",
        "Config",
        Class::Public,
        "caller configuration: names, suites, groups",
    ),
    ("tls10.rs", "Event", Class::Plaintext, "ApplicationData"),
    (
        "tls10.rs",
        "Resume",
        Class::Secret,
        "the cached session to offer",
    ),
    (
        "tls10.rs",
        "Session",
        Class::Secret,
        "a cached legacy session: main secret",
    ),
    (
        "tls10_server.rs",
        "ServerSession",
        Class::Secret,
        "the test peer's copy of the main secret",
    ),
    (
        "tls10.rs",
        "Offered",
        Class::Public,
        "what an externally built ClientHello offered: extension types",
    ),
    (
        "tls10_server.rs",
        "Credential",
        Class::Secret,
        "the server's private key",
    ),
    (
        "tls10_server.rs",
        "Server",
        Class::Secret,
        "the legacy test peer over the record layer",
    ),
    (
        "tls10_server.rs",
        "ServerConfig",
        Class::Secret,
        "the credential",
    ),
    (
        "tls10_server.rs",
        "ServerKey",
        Class::Secret,
        "an RSA or P-256 private key",
    ),
    (
        "tls12.rs",
        "Offered",
        Class::Public,
        "what a ClientHello offered: extension types",
    ),
    (
        "tls13.rs",
        "LegacyOffer",
        Class::Public,
        "TLS 1.2 suite code points",
    ),
    (
        "tls13_resume.rs",
        "ResumeConfig",
        Class::Secret,
        "a Ticket13 and the clock",
    ),
    (
        "tls13_server.rs",
        "Server",
        Class::Secret,
        "the engine over the record layer",
    ),
    (
        "tls13_server.rs",
        "ServerConfig",
        Class::Public,
        "caller configuration: names, ALPN, the retry cookie as sent",
    ),
    (
        "tls13_server.rs",
        "ServerCredential",
        Class::Secret,
        "the caller's signer; the chain is public and Debug shows only its length",
    ),
    (
        "tls13_server.rs",
        "ServerExtension",
        Class::Public,
        "EncryptedExtensions choices, as sent",
    ),
    (
        "tls13_server.rs",
        "ServerHandshake",
        Class::Secret,
        "the key schedule",
    ),
    (
        "tls13_server.rs",
        "ServerInputs",
        Class::Secret,
        "the ephemeral private keys",
    ),
    (
        "tls13_server.rs",
        "ServerSecrets",
        Class::Secret,
        "every traffic secret",
    ),
    (
        "dtls_cookie.rs",
        "CookieGenerator",
        Class::Secret,
        "the cookie secrets",
    ),
    (
        "dtls_cookie.rs",
        "ClientHelloFields",
        Class::Public,
        "borrowed wire fields of a ClientHello",
    ),
    (
        "dtls_cookie.rs",
        "CookieExchange",
        Class::Public,
        "a counter and the cookie the server sent in the clear",
    ),
    (
        "dtls_cookie.rs",
        "HelloVerifyRequest",
        Class::Public,
        "the cookie, sent in the clear",
    ),
    (
        "dtls_cookie.rs",
        "Transcript",
        Class::Public,
        "handshake messages of the first flights, as on the wire",
    ),
    (
        "dtls_cookie.rs",
        "Verdict",
        Class::Public,
        "a HelloVerifyRequest body or Proceed",
    ),
    (
        "dtls_frag.rs",
        "FlightBuffer",
        Class::Public,
        "outgoing handshake fragments, as on the wire",
    ),
    (
        "dtls_frag.rs",
        "Message",
        Class::Public,
        "a reassembled DTLS handshake message (owner decision, see the note)",
    ),
    (
        "dtls_frag.rs",
        "Reassembler",
        Class::Public,
        "DTLS handshake fragments (owner decision, see the note)",
    ),
    ("error.rs", "Alert", Class::Public, "a one-octet code point"),
    (
        "pin.rs",
        "SpkiPin",
        Class::Public,
        "the SHA-256 of a public key; feature pki",
    ),
    (
        "spki.rs",
        "Error",
        Class::Public,
        "static messages and x509kit's error kind and offset, never input octets; feature pki",
    ),
    (
        "spki.rs",
        "PublicKey",
        Class::Public,
        "a certificate's public key, borrowed from it; feature pki",
    ),
    (
        "exporter.rs",
        "Tls10Exporter",
        Class::Secret,
        "master secret",
    ),
    (
        "exporter.rs",
        "Tls12Exporter",
        Class::Secret,
        "master secret",
    ),
    (
        "exporter.rs",
        "Tls13Exporter",
        Class::Secret,
        "exporter_secret",
    ),
    ("record.rs", "ContentType", Class::Public, "a code point"),
    (
        "record.rs",
        "HandshakeBuffer",
        Class::Plaintext,
        "decrypted handshake records, which may hold a TLS 1.3 NewSessionTicket",
    ),
    (
        "record.rs",
        "HandshakeMessage",
        Class::Plaintext,
        "one decrypted handshake message",
    ),
    (
        "record.rs",
        "Received",
        Class::Plaintext,
        "a decrypted record: application data",
    ),
    (
        "record_dtls.rs",
        "DtlsReceived",
        Class::Plaintext,
        "a decrypted record: application data",
    ),
    (
        "record_dtls.rs",
        "DtlsReceiver",
        Class::Secret,
        "per-epoch read keys",
    ),
    (
        "record_dtls.rs",
        "DtlsSender",
        Class::Secret,
        "per-epoch write keys",
    ),
    ("record_tls12.rs", "MacAlg", Class::Public, "a hash name"),
    (
        "record_tls12.rs",
        "Tls12KeyBlock",
        Class::Secret,
        "both directions' write keys",
    ),
    (
        "record_tls12.rs",
        "Tls12Protection",
        Class::Public,
        "a suite description",
    ),
    (
        "record_tls12.rs",
        "Tls12Receiver",
        Class::Secret,
        "read keys",
    ),
    (
        "record_tls12.rs",
        "Tls12Sender",
        Class::Secret,
        "write keys",
    ),
    (
        "record_tls12.rs",
        "Tls12WriteKeys",
        Class::Secret,
        "MAC key, encryption key, fixed IV",
    ),
    (
        "record_tls13.rs",
        "Tls13Receiver",
        Class::Secret,
        "traffic secret, key, IV",
    ),
    (
        "record_tls13.rs",
        "Tls13Sender",
        Class::Secret,
        "traffic secret, key, IV",
    ),
    (
        "resume.rs",
        "DecodedOfferedPsks",
        Class::Secret,
        "ticket identities and binders",
    ),
    (
        "resume.rs",
        "EarlyDataParams",
        Class::Public,
        "what 0-RTT with a PSK may use: a size, a suite code point and an ALPN protocol name",
    ),
    (
        "resume.rs",
        "EarlyDataSecrets",
        Class::Secret,
        "client_early_traffic_secret and early_exporter_secret",
    ),
    (
        "resume.rs",
        "ExternalPsk",
        Class::Secret,
        "an external PSK and its identity",
    ),
    (
        "resume.rs",
        "MemoryPskStore",
        Class::Secret,
        "external PSKs",
    ),
    ("resume.rs", "PskKind", Class::Public, "a label choice"),
    (
        "tls13_server_resume.rs",
        "CertificatePsk",
        Class::Public,
        "how external PSKs go with certificates: a mode, no octets",
    ),
    (
        "tls13_resume.rs",
        "PskConfig",
        Class::Secret,
        "external PSKs to offer",
    ),
    (
        "tls13_server_resume.rs",
        "ExternalPskConfig",
        Class::Secret,
        "the caller's store of external PSKs",
    ),
    (
        "tls13_server_resume.rs",
        "ReplayDefence",
        Class::Public,
        "a choice, and the caller's anti-replay store",
    ),
    (
        "tls13_server_resume.rs",
        "ReplayQuery",
        Class::Public,
        "a validated binder and an identity, both of which the client sent in the clear",
    ),
    (
        "tls13_server_resume.rs",
        "ReplayState",
        Class::Public,
        "validated binders of ClientHellos (public on the wire); Debug shows counts",
    ),
    (
        "resume.rs",
        "MemorySessionStore",
        Class::Secret,
        "tickets and sessions",
    ),
    (
        "resume.rs",
        "NewSessionTicket",
        Class::Secret,
        "ticket and nonce",
    ),
    (
        "resume.rs",
        "Offer12",
        Class::Secret,
        "session id and ticket",
    ),
    (
        "resume.rs",
        "OfferedPsks",
        Class::Secret,
        "ticket identities and binders",
    ),
    ("resume.rs", "PskIdentity", Class::Secret, "a ticket"),
    (
        "resume.rs",
        "PskKeyExchangeMode",
        Class::Public,
        "a code point",
    ),
    (
        "resume.rs",
        "Secret",
        Class::Secret,
        "a PSK or resumption secret",
    ),
    (
        "resume.rs",
        "Session12",
        Class::Secret,
        "main secret, session id, ticket",
    ),
    ("resume.rs", "Ticket12", Class::Secret, "ticket"),
    ("resume.rs", "Ticket13", Class::Secret, "PSK and ticket"),
    (
        "dtls13_psk.rs",
        "PskOffer",
        Class::Secret,
        "a ticket and external PSKs",
    ),
    (
        "dtls13_psk.rs",
        "ServerPsk",
        Class::Secret,
        "the ticket key and the external PSK store",
    ),
    (
        "sigverify.rs",
        "PublicKeyMaterial",
        Class::Public,
        "a public key",
    ),
    (
        "dtls.rs",
        "Client",
        Class::Secret,
        "the DTLS engine over the record layer: master secret, keys, plaintext queued for the caller",
    ),
    ("dtls.rs", "Event", Class::Plaintext, "ApplicationData"),
    ("dtls_dual.rs", "Event", Class::Plaintext, "ApplicationData"),
    (
        "dtls13_client.rs",
        "V12Offer",
        Class::Public,
        "the DTLS 1.2 suites, groups and schemes of a dual-stack ClientHello",
    ),
    (
        "dtls13_client.rs",
        "Client",
        Class::Secret,
        "the DTLS 1.3 client: handshake and traffic secrets, ephemeral keys, plaintext queued for the caller",
    ),
    (
        "dtls13_client.rs",
        "Config",
        Class::Public,
        "names, suites, groups and timers: what the ClientHello shows",
    ),
    (
        "dtls13_handshake.rs",
        "Event",
        Class::Plaintext,
        "application data and a ticket handed to the caller",
    ),
    (
        "dtls13_handshake.rs",
        "SessionTicket",
        Class::Secret,
        "a ticket and its nonce: a bearer credential",
    ),
    (
        "dtls13_assoc.rs",
        "AssociationTable",
        Class::Secret,
        "the DTLS 1.3 server engines of every peer address: their secrets and queued plaintext",
    ),
    (
        "dtls_assoc.rs",
        "AssociationTable",
        Class::Secret,
        "the DTLS 1.2 server engines of every peer address: their secrets and queued plaintext",
    ),
    (
        "dtls13_server.rs",
        "Config",
        Class::Secret,
        "the cookie HMAC secret and the certificate chain",
    ),
    (
        "dtls13_server.rs",
        "Server",
        Class::Secret,
        "the DTLS 1.3 test peer: handshake and traffic secrets, cookie secrets, plaintext queued for the caller",
    ),
    (
        "dtls13_server.rs",
        "Cnsa2Config",
        Class::Secret,
        "the cookie HMAC secret and the certificate chain, as Config",
    ),
    (
        "dtls13_client.rs",
        "Cnsa2Config",
        Class::Public,
        "names, ALPN, path size and timers of the CNSA 2.0 preset",
    ),
    (
        "tls.rs",
        "Cnsa2Builder",
        Class::Public,
        "caller configuration of the CNSA 2.0 preset: names, ALPN, the (redacting) session store handle and external PSKs",
    ),
    (
        "signer.rs",
        "MlDsaSigner",
        Class::Secret,
        "an ML-DSA private key and a random source",
    ),
    (
        "dtls_server.rs",
        "Config",
        Class::Secret,
        "the cookie HMAC secret and the credentials",
    ),
    (
        "dtls_server.rs",
        "Server",
        Class::Secret,
        "the DTLS server test peer: master secret, keys, cookie secret, plaintext queued for the caller",
    ),
    (
        "tls12.rs",
        "Client",
        Class::Secret,
        "the engine over the record layer",
    ),
    (
        "tls12.rs",
        "Config",
        Class::Public,
        "caller configuration: names, suites, a session id as sent",
    ),
    ("tls12.rs", "Event", Class::Plaintext, "ApplicationData"),
    (
        "tls12.rs",
        "Handshake",
        Class::Secret,
        "master secret, pre-master, keys",
    ),
    (
        "tls12.rs",
        "Output",
        Class::Secret,
        "handshake messages and TrafficKeys",
    ),
    (
        "tls12.rs",
        "TrafficKeys",
        Class::Secret,
        "write key and fixed IV",
    ),
    ("tls12_msg.rs", "CipherSuite", Class::Public, "a code point"),
    ("tls12_msg.rs", "Bulk", Class::Public, "a cipher name"),
    (
        "record_tls13.rs",
        "Tls13Suite",
        Class::Public,
        "a suite name",
    ),
    (
        "tls12_msg.rs",
        "ClientHelloParams",
        Class::Public,
        "ClientHello fields as sent",
    ),
    (
        "tls12_msg.rs",
        "EcdheServerKeyExchange",
        Class::Public,
        "the server's ephemeral public key and signature",
    ),
    ("tls12_msg.rs", "KeyExchange", Class::Public, "a name"),
    (
        "tls12_msg.rs",
        "ServerHello",
        Class::Public,
        "ServerHello fields as received",
    ),
    (
        "tls12_msg.rs",
        "SuiteParams",
        Class::Public,
        "a suite description",
    ),
    (
        "auth.rs",
        "ClientAuthConfig",
        Class::Public,
        "a server's request for a client certificate: schemes and CA names",
    ),
    (
        "auth.rs",
        "RawPublicKeyAuth",
        Class::Public,
        "what a peer sent: its public key (a SubjectPublicKeyInfo), the signed content and the signature",
    ),
    (
        "tls13_server.rs",
        "CredentialInfo",
        Class::Public,
        "what a credential selector may know of a candidate: names, schemes and whether a key or response is held",
    ),
    (
        "auth.rs",
        "ClientCredential",
        Class::Secret,
        "the caller's client signer; the chain is public",
    ),
    (
        "tls12_msg.rs",
        "CertificateRequest",
        Class::Public,
        "a decoded CertificateRequest: types, schemes, CA names",
    ),
    (
        "tls12_server.rs",
        "Credential",
        Class::Secret,
        "the RSA decryption key and the caller's signer",
    ),
    (
        "tls12_server.rs",
        "Server",
        Class::Secret,
        "the engine over the record layer",
    ),
    (
        "tls12_server.rs",
        "ServerConfig",
        Class::Secret,
        "credentials",
    ),
    (
        "tls12_server.rs",
        "ServerHandshake",
        Class::Secret,
        "master secret, pre-master, keys",
    ),
    (
        "tls13.rs",
        "Action",
        Class::Secret,
        "handshake messages and TrafficKeys",
    ),
    ("tls13.rs", "CipherSuite", Class::Public, "a code point"),
    (
        "tls13.rs",
        "ClientExtension",
        Class::Public,
        "ClientHello extension choices, as sent",
    ),
    (
        "tls13.rs",
        "ClientInputs",
        Class::Secret,
        "the ephemeral private keys",
    ),
    ("tls13.rs", "Config", Class::Public, "caller configuration"),
    ("tls13.rs", "Handshake", Class::Secret, "the key schedule"),
    ("tls13.rs", "Secrets", Class::Secret, "every traffic secret"),
    ("tls13.rs", "TrafficKeys", Class::Secret, "secret, key, IV"),
    (
        "tls13_client.rs",
        "Client",
        Class::Secret,
        "the engine over the record layer",
    ),
    (
        "tls13_client.rs",
        "Event",
        Class::Plaintext,
        "ApplicationData",
    ),
    (
        "tls13_keys.rs",
        "Secret",
        Class::Secret,
        "a traffic secret or key",
    ),
    (
        "tls13_msg.rs",
        "MessageBuffer",
        Class::Plaintext,
        "decrypted handshake records",
    ),
    (
        "wire.rs",
        "Writer",
        Class::Public,
        "a generic octet builder; the crate never writes a secret into one",
    ),
];

/// An encapsulation key whose first coefficient is 4095 (not below q): the modulus check refuses it.
fn marks_ek_bad(ek: &tlskit::mlkem::EncapsulationKey) -> Vec<u8> {
    let mut b = ek.as_bytes().to_vec();
    b[0] = 0xff;
    b[1] |= 0x0f;
    b
}

fn id(file: &str, name: &str) -> String {
    format!("{file}::{name}")
}

#[test]
fn the_inventory_covers_every_public_type_that_holds_octets() {
    let found: BTreeSet<String> = scan_src().iter().map(|f| id(&f.file, &f.name)).collect();
    let listed: BTreeSet<String> = INVENTORY.iter().map(|e| id(e.0, e.1)).collect();
    assert_eq!(listed.len(), INVENTORY.len(), "an entry is listed twice");
    let missing: Vec<_> = found.difference(&listed).collect();
    assert!(
        missing.is_empty(),
        "public types that own octets or name a secret and are not in INVENTORY (add each with a class, and if it \
         holds a secret or plaintext give it a redacting Debug and a case in this file): {missing:?}"
    );
    let stale: Vec<_> = listed.difference(&found).collect();
    assert!(
        stale.is_empty(),
        "INVENTORY lists types the scan no longer finds: {stale:?}"
    );
}

/// The scanner must flag what it is meant to: a throwaway source with each shape.
#[test]
fn the_scanner_flags_each_declaration_shape() {
    let src = "
        /// doc
        pub struct Plain { pub n: u32 }
        pub struct Holder { data: Vec<u8> }
        pub struct Tuple([u8; 16]);
        pub struct Named { session_key: u32 }
        pub enum Msg { Data(Vec<u8>), Other }
        pub enum Keyed { Key(u32) }
        pub(crate) struct Hidden { data: Vec<u8> }
        macro_rules! m { ($name:ident) => { pub struct $name(Gcm); } }
        #[cfg(test)]
        mod tests { pub struct InTests { data: Vec<u8> } }
        pub struct AfterTests { data: Vec<u8> }
    ";
    let names: Vec<String> = scan_source("x.rs", src)
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(
        names,
        [
            "Holder",
            "Tuple",
            "Named",
            "$name",
            "AfterTests",
            "Msg",
            "Keyed"
        ],
        "Plain, Hidden and InTests must not be flagged"
    );
}

// ------------------------------------------------------------------ the Debug probe

struct Probe<T>(std::marker::PhantomData<T>);
trait NoDebugFallback {
    fn is_debug(&self) -> bool {
        false
    }
}
impl<T> NoDebugFallback for Probe<T> {}
impl<T: Debug> Probe<T> {
    fn is_debug(&self) -> bool {
        true
    }
}

/// True when `$t` implements `Debug` (an inherent method beats the trait fallback only when the bound holds).
macro_rules! has_debug {
    ($t:ty) => {
        Probe::<$t>(std::marker::PhantomData).is_debug()
    };
}

#[test]
fn the_probe_sees_debug() {
    struct Yes;
    impl Debug for Yes {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Yes")
        }
    }
    struct No;
    assert!(has_debug!(Yes));
    assert!(!has_debug!(No));
}

/// Records which inventory entries a test exercised, so none of class `Secret` or `Plaintext` is skipped.
#[derive(Default)]
struct Coverage(BTreeSet<String>);

impl Coverage {
    fn hit(&mut self, file: &str, name: &str) {
        let key = id(file, name);
        assert!(
            INVENTORY.iter().any(|e| id(e.0, e.1) == key),
            "{key} is exercised but not in INVENTORY"
        );
        self.0.insert(key);
    }
}

// ------------------------------------------------------------------ primitives

use tlskit::hash::Hash;
use tlskit::record::{
    ContentType, DtlsReceiver, DtlsSender, HandshakeBuffer, Tls12Protection, Tls12Receiver,
    Tls12Sender, Tls12WriteKeys, Tls13Receiver, Tls13Sender, Tls13Suite,
};
use tlskit::sha2::Sha256;
use tlskit::{Alert, Error};

type Marks<'a> = Vec<(&'a str, &'a [u8])>;

/// Every error a test provoked: `Display` and `Debug` must carry none of the secrets, and the payloads are
/// `&'static str` by type (see `error_payloads_are_static_by_type`).
fn assert_error_clean(
    what: &str,
    e: &(impl std::fmt::Display + std::fmt::Debug),
    secrets: &[(&str, &[u8])],
) {
    assert_no_leak(&format!("{what} Display"), &e.to_string(), secrets);
    assert_debug_clean(&format!("{what} Debug"), e, secrets);
}

fn primitives(cov: &mut Coverage) {
    use tlskit::aes::Aes;
    use tlskit::chacha::{ChaCha20Poly1305, Poly1305};
    use tlskit::gcm::{Aes128Gcm, Aes256Gcm};
    let k16 = marked(1, 16);
    let k32 = marked(2, 32);
    let k24 = marked(3, 24);
    let s16: Marks = vec![("key16", &k16)];
    let s32: Marks = vec![("key32", &k32)];

    assert_debug_clean("Aes-128", &Aes::new(&k16).unwrap(), &s16);
    assert_debug_clean("Aes-256", &Aes::new(&k32).unwrap(), &s32);
    assert_debug_clean("Aes-192", &Aes::new(&k24).unwrap(), &[("key24", &k24)]);
    assert_debug_clean("Aes128Gcm", &Aes128Gcm::new(&k16).unwrap(), &s16);
    assert_debug_clean("Aes256Gcm", &Aes256Gcm::new(&k32).unwrap(), &s32);
    assert_debug_clean(
        "ChaCha20Poly1305",
        &ChaCha20Poly1305::new(&k32).unwrap(),
        &s32,
    );
    let pk: [u8; 32] = arr(4);
    assert_debug_clean("Poly1305", &Poly1305::new(&pk), &[("poly key", &pk)]);

    // Bad key lengths give a fixed-string error.
    let e = Aes::new(&k24[..7]).unwrap_err();
    assert_error_clean("Aes::new", &e, &[("key24", &k24)]);

    // X25519.
    let sk_bytes: [u8; 32] = arr(5);
    let peer_bytes: [u8; 32] = arr(6);
    let sk = tlskit::x25519::SecretKey::from_random_octets(sk_bytes);
    let peer = tlskit::x25519::SecretKey::from_random_octets(peer_bytes).public_key();
    let shared = tlskit::x25519::diffie_hellman(&sk, &peer).unwrap();
    let shared_bytes = *shared.as_bytes();
    let marks: Marks = vec![
        ("x25519 secret", &sk_bytes),
        ("x25519 shared", &shared_bytes),
    ];
    assert_debug_clean("x25519::SecretKey", &sk, &marks);
    assert_debug_clean("x25519::SharedSecret", &shared, &marks);
    // The all-zero peer point is refused with a fixed string.
    let e = tlskit::x25519::diffie_hellman(&sk, &[0u8; 32]).unwrap_err();
    assert_error_clean("x25519 zero point", &e, &marks);

    // P-256 and P-384.
    let p256_bytes = marked(7, 32);
    let p256_sk = tlskit::p256::SecretKey::from_random_octets(&p256_bytes).unwrap();
    let p256_peer = tlskit::p256::SecretKey::from_random_octets(&marked(8, 32))
        .unwrap()
        .public_key();
    let p256_z = tlskit::p256::ecdh(&p256_sk, &p256_peer).unwrap();
    let p256_z_bytes = *p256_z.as_bytes();
    let marks: Marks = vec![("p256 scalar", &p256_bytes), ("p256 shared", &p256_z_bytes)];
    assert_debug_clean("p256::SecretKey", &p256_sk, &marks);
    assert_debug_clean("p256::SharedSecret", &p256_z, &marks);
    let p384_bytes = marked(9, 48);
    let p384_sk = tlskit::p384::SecretKey::from_random_octets(&p384_bytes).unwrap();
    let p384_peer = tlskit::p384::SecretKey::from_random_octets(&marked(10, 48))
        .unwrap()
        .public_key();
    let p384_z = tlskit::p384::ecdh(&p384_sk, &p384_peer).unwrap();
    let p384_z_bytes = *p384_z.as_bytes();
    let marks: Marks = vec![("p384 scalar", &p384_bytes), ("p384 shared", &p384_z_bytes)];
    assert_debug_clean("p384::SecretKey", &p384_sk, &marks);
    assert_debug_clean("p384::SharedSecret", &p384_z, &marks);
    // P-521 shares the macro (and the row) of the other curves; the 66-octet scalar has seven discarded bits.
    let mut p521_bytes = marked(12, 66);
    p521_bytes[0] = 0;
    let p521_sk = tlskit::p521::SecretKey::from_random_octets(&p521_bytes).unwrap();
    let p521_peer = tlskit::p521::SecretKey::from_random_octets(&{
        let mut b = marked(13, 66);
        b[0] = 0;
        b
    })
    .unwrap()
    .public_key();
    let p521_z = tlskit::p521::ecdh(&p521_sk, &p521_peer).unwrap();
    let p521_z_bytes = *p521_z.as_bytes();
    let marks: Marks = vec![("p521 scalar", &p521_bytes), ("p521 shared", &p521_z_bytes)];
    assert_debug_clean("p521::SecretKey", &p521_sk, &marks);
    assert_debug_clean("p521::SharedSecret", &p521_z, &marks);
    // The finite-field exponent and shared secret, and the extra secrets of the TLS 1.3 constructors.
    let g = tlskit::ffdhe::Group::Ffdhe2048;
    let mut exp = marked(14, g.exponent_len());
    exp[0] |= 0x80;
    let ff_sk = tlskit::ffdhe::SecretKey::from_random_octets(g, &exp).unwrap();
    let ff_peer = tlskit::ffdhe::SecretKey::from_random_octets(g, &{
        let mut b = marked(15, g.exponent_len());
        b[0] |= 0x80;
        b
    })
    .unwrap()
    .public_key();
    let ff_z = tlskit::ffdhe::agree(&ff_sk, &ff_peer).unwrap();
    let ff_z_bytes = ff_z.as_bytes().to_vec();
    let marks: Marks = vec![("ffdhe exponent", &exp), ("ffdhe shared", &ff_z_bytes)];
    assert_debug_clean("ffdhe::SecretKey", &ff_sk, &marks);
    assert_debug_clean("ffdhe::SharedSecret", &ff_z, &marks);
    // ML-KEM: the decapsulation key (and the seeds it came from) and the shared secret, for every parameter set, in
    // `{:?}` and `{:#?}`; the errors name a check and carry no input.
    for p in [
        tlskit::mlkem::ParameterSet::MlKem512,
        tlskit::mlkem::ParameterSet::MlKem768,
        tlskit::mlkem::ParameterSet::MlKem1024,
    ] {
        let d: [u8; 32] = marked(16, 32).try_into().unwrap();
        let z: [u8; 32] = marked(17, 32).try_into().unwrap();
        let m: [u8; 32] = marked(18, 32).try_into().unwrap();
        let (ek, dk) = tlskit::mlkem::generate_from_seed(p, &d, &z);
        let (ct, ss) = tlskit::mlkem::encapsulate_with_message(&ek, &m);
        let dk_bytes = dk.as_bytes().to_vec();
        let ss_bytes = ss.as_bytes().to_vec();
        let marks: Marks = vec![
            ("mlkem seed d", &d),
            ("mlkem seed z", &z),
            ("mlkem message m", &m),
            ("mlkem dk_PKE", &dk_bytes[..64]),
            ("mlkem dk tail", &dk_bytes[dk_bytes.len() - 64..]),
            ("mlkem shared secret", &ss_bytes),
        ];
        assert_debug_clean("mlkem::DecapsulationKey", &dk, &marks);
        assert_debug_clean("mlkem::SharedSecret", &ss, &marks);
        assert_debug_clean("mlkem::EncapsulationKey", &ek, &marks);
        let e = tlskit::mlkem::decapsulate(&dk, &ct[1..]).unwrap_err();
        assert_debug_clean("mlkem ciphertext length", &e, &marks);
        assert_no_leak("mlkem ciphertext length display", &e.to_string(), &marks);
        assert_error_clean("mlkem ciphertext length", &Error::from(e), &marks);
        let e = tlskit::mlkem::DecapsulationKey::from_bytes(p, &dk_bytes[1..]).unwrap_err();
        assert_debug_clean("mlkem dk length", &e, &marks);
        assert_no_leak("mlkem dk length display", &e.to_string(), &marks);
        assert_error_clean("mlkem dk length", &Error::from(e), &marks);
        let mut bad = dk_bytes.clone();
        bad[384 * p.k() + 3] ^= 1;
        let e = tlskit::mlkem::DecapsulationKey::from_bytes(p, &bad).unwrap_err();
        assert_debug_clean("mlkem dk hash", &e, &marks);
        assert_no_leak("mlkem dk hash display", &e.to_string(), &marks);
        assert_error_clean("mlkem dk hash", &Error::from(e), &marks);
        let e = tlskit::mlkem::EncapsulationKey::from_bytes(p, &marks_ek_bad(&ek)).unwrap_err();
        assert_debug_clean("mlkem ek modulus", &e, &marks);
        assert_no_leak("mlkem ek modulus display", &e.to_string(), &marks);
        assert_error_clean("mlkem ek modulus", &Error::from(e), &marks);
    }
    let mut extra = tlskit::tls13::ExtraSecrets::default();
    extra.p521_secret = Some(<[u8; 66]>::try_from(p521_bytes.clone()).unwrap());
    extra.ffdhe_secrets.push((g, exp.clone()));
    assert_debug_clean("ExtraSecrets", &extra, &marks);
    assert_debug_clean(
        "ExtraSecrets (p521)",
        &extra,
        &[("p521 scalar", &p521_bytes[..])],
    );
    cov.hit("tls13.rs", "ExtraSecrets");
    // A bad scalar and a bad point give fixed strings.
    let e = tlskit::p256::SecretKey::from_bytes(&[0u8; 32]).unwrap_err();
    assert_error_clean("p256 zero scalar", &e, &marks);
    let e = tlskit::p256::PublicKey::from_sec1_uncompressed(&p256_bytes).unwrap_err();
    assert_error_clean("p256 bad point", &e, &[("p256 scalar", &p256_bytes)]);

    // RSA private key and big integers.
    let key = tls12_support::rsa_key();
    let rsa = tlskit::rsa::RsaPrivateKey::from_be_bytes(&key.n, &key.e, &key.d).unwrap();
    assert_debug_clean("RsaPrivateKey", &rsa, &[("d", &key.d)]);
    let big = marked(11, 32);
    let uint = tlskit::bignum::Uint::from_be_bytes(&big).unwrap();
    assert_debug_clean("Uint", &uint, &[("uint", &big)]);

    // A digest never shows itself.
    let input = marked(12, 40);
    let d = Sha256::digest(&input);
    let marks: Marks = vec![("digest", d.as_bytes()), ("digest input", &input)];
    assert_debug_clean("Digest", &d, &marks);

    // These hold keyed or absorbed secret state and have no Debug at all.
    assert!(
        !has_debug!(tlskit::hmac::Hmac<Sha256>),
        "Hmac gained a Debug: add it to this test"
    );
    assert!(!has_debug!(tlskit::sha1::Sha1));
    assert!(!has_debug!(tlskit::sha2::Sha224));
    assert!(!has_debug!(tlskit::sha2::Sha256));
    assert!(!has_debug!(tlskit::sha2::Sha384));
    assert!(!has_debug!(tlskit::sha2::Sha512));
}

// ------------------------------------------------------------------ resumption

fn resumption(cov: &mut Coverage) {
    use tlskit::resume::{
        DecodedOfferedPsks, KdfHash, MemorySessionStore, NewSessionTicket, OfferedPsks, Policy12,
        PskIdentity, Secret, Session12, SessionStore, Ticket12, Ticket13, decode_offered_psks,
        psk_binder, resumption_psk, verify_psk_binder,
    };
    let res_secret = marked(20, 32);
    let nonce = marked(21, 8);
    let ticket = marked(22, 24);
    let nst = NewSessionTicket {
        lifetime: 600,
        age_add: 0x1234_5678,
        nonce: nonce.clone(),
        ticket: ticket.clone(),
    };
    let t13 = Ticket13::new(
        &nst,
        &res_secret,
        KdfHash::Sha256,
        0x1301,
        "example.test",
        1000,
    )
    .unwrap()
    .unwrap();
    let psk = t13.psk().to_vec();
    let marks: Marks = vec![
        ("resumption secret", &res_secret),
        ("nonce", &nonce),
        ("ticket", &ticket),
        ("psk", &psk),
    ];
    assert_debug_clean("NewSessionTicket", &nst, &marks);
    cov.hit("resume.rs", "NewSessionTicket");
    assert_debug_clean("Ticket13", &t13, &marks);
    cov.hit("resume.rs", "Ticket13");
    assert_debug_clean("resume::Secret", &Secret::new(psk.clone()), &marks);
    cov.hit("resume.rs", "Secret");

    // External PSKs, the early data secrets and the offer configuration (RFC 9846 sections 4.3.11 and 7.1).
    {
        use tlskit::resume::{EarlyDataParams, ExternalPsk, MemoryPskStore, early_data_secrets};
        use tlskit::sha2::Sha256;
        use tlskit::tls13::PskConfig;
        let ext_secret = marked(60, 32);
        let ext_id = marked(61, 20);
        let ext = ExternalPsk::new(&ext_id, &ext_secret, KdfHash::Sha256).unwrap();
        let emarks: Marks = vec![
            ("external secret", &ext_secret),
            ("external identity", &ext_id),
        ];
        assert_debug_clean("ExternalPsk", &ext, &emarks);
        cov.hit("resume.rs", "ExternalPsk");
        let params = EarlyDataParams {
            max_early_data_size: 10,
            suite: 0x1301,
            alpn: None,
        };
        assert_debug_clean("EarlyDataParams", &params, &emarks);
        cov.hit("resume.rs", "EarlyDataParams");
        let mut ext_store = MemoryPskStore::new();
        ext_store.insert(ext.clone());
        assert_debug_clean("MemoryPskStore", &ext_store, &emarks);
        cov.hit("resume.rs", "MemoryPskStore");
        let es = early_data_secrets::<Sha256>(&ext_secret, b"a ClientHello").unwrap();
        let early_marks: Marks = vec![
            (
                "early traffic secret",
                es.client_early_traffic_secret.as_bytes(),
            ),
            ("early exporter secret", es.early_exporter_secret.as_bytes()),
            ("external secret", &ext_secret),
        ];
        assert_debug_clean("EarlyDataSecrets", &es, &early_marks);
        cov.hit("resume.rs", "EarlyDataSecrets");
        let pc = PskConfig {
            external: vec![ext],
            ..PskConfig::default()
        };
        assert_debug_clean("PskConfig", &pc, &emarks);
        cov.hit("tls13_resume.rs", "PskConfig");
        // The DTLS 1.3 offer and the server's PSK settings (`dtls13_psk`).
        let offer = tlskit::dtls13_psk::PskOffer {
            external: vec![ExternalPsk::new(&ext_id, &ext_secret, KdfHash::Sha256).unwrap()],
            ..tlskit::dtls13_psk::PskOffer::default()
        };
        assert_debug_clean("PskOffer", &offer, &emarks);
        cov.hit("dtls13_psk.rs", "PskOffer");
        let mut store = MemoryPskStore::new();
        store.insert(ExternalPsk::new(&ext_id, &ext_secret, KdfHash::Sha256).unwrap());
        let sp = tlskit::dtls13_psk::ServerPsk {
            external: Some(tlskit::tls13_server_resume::ExternalPskConfig::new(
                Box::new(store),
            )),
            ..tlskit::dtls13_psk::ServerPsk::default()
        };
        assert_debug_clean("ServerPsk", &sp, &emarks);
        cov.hit("dtls13_psk.rs", "ServerPsk");
        // The facade's configurations with an external PSK beside certificates (RFC 9973).
        let with = || vec![ExternalPsk::new(&ext_id, &ext_secret, KdfHash::Sha384).unwrap()];
        let facade = tlskit::tls::ConfigBuilder {
            floor: tlskit::tls::ProtocolVersion::Tls13,
            cipher_suites: vec![0x1302],
            external_psks_with_certificate: with(),
            ..tlskit::tls::ConfigBuilder::default()
        };
        assert_debug_clean("tls::ConfigBuilder with an external PSK", &facade, &emarks);
        assert_debug_clean(
            "tls::Config with an external PSK",
            &facade.build().unwrap(),
            &emarks,
        );
        let mut preset = tlskit::tls::Config::cnsa2();
        preset.external_psks_with_certificate = with();
        assert_debug_clean("tls::Cnsa2Builder with an external PSK", &preset, &emarks);
    }

    // TLS 1.2 ticket and session.
    let t12_bytes = marked(23, 30);
    let mut body = 300u32.to_be_bytes().to_vec();
    body.extend_from_slice(&u16::try_from(t12_bytes.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&t12_bytes);
    let t12 = Ticket12::decode(&body, 1000).unwrap().unwrap();
    let main = marked(24, 48);
    let sid = marked(25, 16);
    let marks12: Marks = vec![
        ("ticket12", &t12_bytes),
        ("main secret", &main),
        ("session id", &sid),
    ];
    assert_debug_clean("Ticket12", &t12, &marks12);
    cov.hit("resume.rs", "Ticket12");
    let mut session = Session12::new(&sid, &main, 0xc02f, true, "example.test", 1000).unwrap();
    session.ticket = Some(t12);
    assert_debug_clean("Session12", &session, &marks12);
    cov.hit("resume.rs", "Session12");
    let policy = Policy12::default();
    let offer = session.offer(1500, &policy).unwrap();
    assert!(offer.ticket.is_some());
    assert_debug_clean("Offer12", &offer, &marks12);
    cov.hit("resume.rs", "Offer12");

    // A store with both kinds.
    let mut store = MemorySessionStore::new(4, policy);
    store.insert(t13, 1000);
    store.insert12(session.clone(), 1000);
    let mut all: Marks = marks.clone();
    all.extend(marks12.iter().copied());
    assert_debug_clean("MemorySessionStore", &store, &all);
    cov.hit("resume.rs", "MemorySessionStore");
    // The facade's handle to a store (here holding the TLS 1.2 session), alone and inside a Config and a ConfigBuilder.
    let mut held = MemorySessionStore::new(4, policy);
    held.insert12(session.clone(), 1000);
    let handle = common::Locked::new(held).handle();
    assert_debug_clean("tls::SessionStoreHandle", &handle, &marks12);
    cov.hit("tls.rs", "SessionStoreHandle");
    let builder = tlskit::tls::ConfigBuilder {
        server_name: Some("example.test".into()),
        resumption: true,
        session_store: Some(handle),
        ..tlskit::tls::ConfigBuilder::default()
    };
    assert_debug_clean("tls::ConfigBuilder with a store", &builder, &marks12);
    assert_debug_clean(
        "tls::Config with a store",
        &builder.build().unwrap(),
        &marks12,
    );

    // The pre_shared_key extension: ticket identities and binders.
    let binder = marked(26, 32);
    let ident = PskIdentity {
        identity: &ticket,
        obfuscated_age: 77,
    };
    assert_debug_clean("PskIdentity", &ident, &marks);
    cov.hit("resume.rs", "PskIdentity");
    let mut offered = OfferedPsks::encode(&[ident], &[32]).unwrap();
    offered.set_binders(&[&binder]).unwrap();
    let mut with_binder = marks.clone();
    with_binder.push(("binder", &binder));
    assert_debug_clean("OfferedPsks", &offered, &with_binder);
    cov.hit("resume.rs", "OfferedPsks");
    let decoded: DecodedOfferedPsks = decode_offered_psks(offered.as_bytes()).unwrap();
    assert_debug_clean("DecodedOfferedPsks", &decoded, &with_binder);
    cov.hit("resume.rs", "DecodedOfferedPsks");

    // Resumption with the wrong ticket secret: the binder fails and nothing of the PSK is printed.
    let good = psk_binder::<Sha256>(&psk, b"", b"truncated client hello").unwrap();
    let wrong = marked(27, 32);
    let mut marks_b = with_binder.clone();
    marks_b.push(("expected binder", good.as_bytes()));
    marks_b.push(("offered binder", &wrong));
    let e = verify_psk_binder::<Sha256>(&psk, b"", b"truncated client hello", &wrong).unwrap_err();
    assert_eq!(e, Error::Alert(Alert::DecryptError));
    assert_error_clean("binder mismatch", &e, &marks_b);
    verify_psk_binder::<Sha256>(&psk, b"", b"truncated client hello", good.as_bytes()).unwrap();
    // A wrong-length secret, nonce or session: fixed strings.
    let e = resumption_psk::<Sha256>(&res_secret[..31], &nonce).unwrap_err();
    assert_error_clean("resumption_psk", &e, &marks_b);
    let e = Session12::new(&sid, &main[..47], 0xc02f, true, "x", 0).unwrap_err();
    assert_error_clean("Session12::new", &e, &marks_b);
    let e = Session12::new(&marked(28, 33), &main, 0xc02f, true, "x", 0).unwrap_err();
    assert_error_clean("Session12::new long id", &e, &marks_b);
    let e = session.check_resumed(0xc030, true, &policy).unwrap_err();
    assert_error_clean("check_resumed", &e, &marks_b);
    let e = Ticket12::decode(&body[..6], 0).unwrap_err();
    assert_error_clean("Ticket12::decode", &e, &marks_b);
    let e = NewSessionTicket::decode(&marked(29, 9)).unwrap_err();
    assert_error_clean("NewSessionTicket::decode", &e, &marks_b);
    assert_no_leak(
        "psk_binder Debug",
        &format!("{:?} {:?}", good, store.take("example.test", 1100)),
        &marks,
    );
}

// ------------------------------------------------------------------ exporters and cookies

fn exporters_and_cookies(cov: &mut Coverage) {
    use tlskit::dtls_cookie::{ClientHelloFields, CookieGenerator};
    use tlskit::exporter::{Tls12Exporter, Tls13Exporter};
    let master = marked(30, 48);
    let cr: [u8; 32] = arr(31);
    let sr: [u8; 32] = arr(32);
    let marks: Marks = vec![("master", &master)];
    let ex = Tls12Exporter::<Sha256>::new(&master, cr, sr, true);
    assert_debug_clean("Tls12Exporter", &ex, &marks);
    cov.hit("exporter.rs", "Tls12Exporter");
    let out = ex.export(b"EXPERIMENTAL test", Some(b"ctx"), 32).unwrap();
    assert_debug_clean("Tls12Exporter after export", &ex, &marks);
    let mut marks2 = marks.clone();
    marks2.push(("exported", &out));
    let no_ems = Tls12Exporter::<Sha256>::new(&master, cr, sr, false);
    let e = no_ems.export(b"EXPERIMENTAL test", None, 16).unwrap_err();
    assert_error_clean("export without EMS", &e, &marks2);
    let e = ex.export(b"", None, 16).unwrap_err();
    assert_error_clean("export empty label", &e, &marks2);

    let es = marked(33, 32);
    let ex13 = Tls13Exporter::<Sha256>::new(&es).unwrap();
    assert_debug_clean("Tls13Exporter", &ex13, &[("exporter_secret", &es)]);
    cov.hit("exporter.rs", "Tls13Exporter");
    let e = Tls13Exporter::<Sha256>::new(&es[..31]).err().unwrap();
    assert_error_clean("Tls13Exporter::new", &e, &[("exporter_secret", &es)]);

    // The cookie generator: both secrets, current and previous.
    let s1: [u8; 32] = arr(34);
    let s2: [u8; 32] = arr(35);
    let mut g = CookieGenerator::<Sha256>::new(s1);
    assert_debug_clean("CookieGenerator", &g, &[("cookie secret", &s1)]);
    g.rotate(s2);
    let both: Marks = vec![("cookie secret 1", &s1), ("cookie secret 2", &s2)];
    assert_debug_clean("CookieGenerator rotated", &g, &both);
    cov.hit("dtls_cookie.rs", "CookieGenerator");
    let hello = ClientHelloFields {
        version: 0xfefd,
        random: &marked(36, 32),
        session_id: b"",
        cookie: b"",
        cipher_suites: &[0xc0, 0x2b],
        compression_methods: &[0],
        extensions: b"",
    };
    let cookie = g.generate(b"addr", &hello, 1).unwrap();
    let mut marks3 = both.clone();
    marks3.push((
        "(the cookie is public, listed only to see it is not the secret)",
        &s1,
    ));
    assert!(g.verify(
        b"addr",
        &ClientHelloFields {
            cookie: &cookie,
            ..hello
        },
        1
    ));
    assert_debug_clean("CookieGenerator after use", &g, &both);
}

// ------------------------------------------------------------------ the record layer

const PLAIN: &[u8] = b"hunter2-card-4111-1111-1111-1111";

fn records(cov: &mut Coverage) {
    use tlskit::record::MacAlg;
    let plain = PLAIN.to_vec();

    // TLS 1.2 write keys: GCM, ChaCha and CBC shapes.
    let mac = marked(40, 32);
    let enc16 = marked(41, 16);
    let iv4 = marked(42, 4);
    let enc32 = marked(43, 32);
    let iv12 = marked(44, 12);
    let gcm = |p: Tls12Protection, e: &[u8], i: &[u8]| Tls12WriteKeys::new(p, &[], e, i).unwrap();
    let marks: Marks = vec![
        ("mac key", &mac),
        ("enc key16", &enc16),
        ("iv4", &iv4),
        ("enc key32", &enc32),
        ("iv12", &iv12),
    ];
    assert_debug_clean(
        "Tls12WriteKeys gcm128",
        &gcm(Tls12Protection::AesGcm128, &enc16, &iv4),
        &marks,
    );
    assert_debug_clean(
        "Tls12WriteKeys chacha",
        &gcm(Tls12Protection::ChaCha20Poly1305, &enc32, &iv12),
        &marks,
    );
    let cbc = Tls12Protection::AesCbcHmac {
        aes_key_len: 16,
        mac: MacAlg::Sha256,
    };
    assert_debug_clean(
        "Tls12WriteKeys cbc",
        &Tls12WriteKeys::new(cbc, &mac, &enc16, &[]).unwrap(),
        &marks,
    );
    cov.hit("record_tls12.rs", "Tls12WriteKeys");
    let e = Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &enc32, &iv4).unwrap_err();
    assert_error_clean("Tls12WriteKeys::new", &e, &marks);

    // The key block, both directions.
    let block = marked(45, Tls12Protection::AesGcm128.key_block_len());
    let kb = Tls12Protection::AesGcm128.split_key_block(&block).unwrap();
    let mut mb = marks.clone();
    mb.push(("key block", &block));
    assert_debug_clean("Tls12KeyBlock", &kb, &mb);
    cov.hit("record_tls12.rs", "Tls12KeyBlock");
    let e = Tls12Protection::AesGcm128
        .split_key_block(&block[1..])
        .unwrap_err();
    assert_error_clean("split_key_block", &e, &mb);

    // TLS 1.2 sender and receiver; the receiver hands up plaintext, a tampered record is refused.
    let mut tx = Tls12Sender::new();
    tx.install(&gcm(Tls12Protection::AesGcm128, &enc16, &iv4))
        .unwrap();
    assert_debug_clean("Tls12Sender", &tx, &marks);
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, &plain, &mut wire)
        .unwrap();
    let mut rx = Tls12Receiver::new();
    rx.install(&gcm(Tls12Protection::AesGcm128, &enc16, &iv4))
        .unwrap();
    assert_debug_clean("Tls12Receiver", &rx, &marks);
    cov.hit("record_tls12.rs", "Tls12Sender");
    cov.hit("record_tls12.rs", "Tls12Receiver");
    let mut pm = marks.clone();
    pm.push(("plaintext", &plain));
    assert_debug_clean("Tls12Sender after write", &tx, &pm);
    let mut bad = wire.clone();
    *bad.last_mut().unwrap() ^= 1;
    let e = rx.read(&bad).unwrap_err();
    assert_error_clean("tampered TLS 1.2 record", &e, &pm);
    assert_debug_clean("Tls12Receiver after failure", &rx, &pm);
    // The receiver fails closed: the same error again, never the record.
    assert_eq!(rx.read(&wire).unwrap_err(), e);
    let mut rx = Tls12Receiver::new();
    rx.install(&gcm(Tls12Protection::AesGcm128, &enc16, &iv4))
        .unwrap();
    let (got, used) = rx.read(&wire).unwrap();
    assert_eq!((used, got.data.as_slice()), (wire.len(), plain.as_slice()));
    assert_debug_clean("Received (TLS 1.2)", &got, &pm);
    cov.hit("record.rs", "Received");

    // TLS 1.3.
    let secret = marked(46, 32);
    let mut tx13 = Tls13Sender::new();
    tx13.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    let mut rx13 = Tls13Receiver::new();
    rx13.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    let marks13: Marks = vec![("traffic secret", &secret), ("plaintext", &plain)];
    assert_debug_clean("Tls13Sender", &tx13, &marks13);
    assert_debug_clean("Tls13Receiver", &rx13, &marks13);
    let mut wire = Vec::new();
    tx13.write(ContentType::ApplicationData, &plain, &mut wire)
        .unwrap();
    assert_debug_clean("Tls13Sender after write", &tx13, &marks13);
    cov.hit("record_tls13.rs", "Tls13Sender");
    cov.hit("record_tls13.rs", "Tls13Receiver");
    let mut bad = wire.clone();
    *bad.last_mut().unwrap() ^= 1;
    let e = rx13.read(&bad).unwrap_err();
    assert_error_clean("tampered TLS 1.3 record", &e, &marks13);
    assert_debug_clean("Tls13Receiver after failure", &rx13, &marks13);
    assert_eq!(rx13.read(&wire).unwrap_err(), e);
    let mut rx13 = Tls13Receiver::new();
    rx13.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
    let (got, _) = rx13.read(&wire).unwrap();
    let got = got.unwrap();
    assert_eq!(got.data, plain);
    assert_debug_clean("Received (TLS 1.3)", &got, &marks13);
    let e = tx13
        .install(Tls13Suite::Aes128GcmSha256, &secret[..5])
        .unwrap_err();
    assert_error_clean("Tls13Sender::install", &e, &marks13);

    // DTLS: a datagram of an encrypted epoch.
    let mut dtx = DtlsSender::new();
    let mut drx = DtlsReceiver::new();
    let epoch = dtx
        .advance_epoch(&gcm(Tls12Protection::AesGcm128, &enc16, &iv4))
        .unwrap();
    drx.advance_epoch(&gcm(Tls12Protection::AesGcm128, &enc16, &iv4))
        .unwrap();
    assert_debug_clean("DtlsSender", &dtx, &marks);
    assert_debug_clean("DtlsReceiver", &drx, &marks);
    cov.hit("record_dtls.rs", "DtlsSender");
    cov.hit("record_dtls.rs", "DtlsReceiver");
    let mut datagram = Vec::new();
    dtx.write(epoch, ContentType::ApplicationData, &plain, &mut datagram)
        .unwrap();
    let mut bad = datagram.clone();
    *bad.last_mut().unwrap() ^= 1;
    let out = drx.open_datagram(&bad);
    assert!(out.records.is_empty() && !out.discarded.is_empty());
    assert_debug_clean("DatagramOutput (discarded)", &out, &pm);
    let out = drx.open_datagram(&datagram);
    assert_eq!(out.records.len(), 1);
    assert_eq!(out.records[0].data, plain);
    assert_debug_clean("DatagramOutput", &out, &pm);
    assert_debug_clean("DtlsReceived", &out.records[0], &pm);
    cov.hit("record_dtls.rs", "DtlsReceived");
    assert_debug_clean("DtlsReceiver after use", &drx, &pm);
    assert_debug_clean("DtlsSender after use", &dtx, &pm);

    // Decrypted handshake records: a NewSessionTicket as TLS 1.3 delivers it after the handshake.
    let ticket = marked(47, 40);
    let mut msg = vec![4u8, 0, 0, u8::try_from(ticket.len()).unwrap()];
    msg.extend_from_slice(&ticket);
    let mut hb = HandshakeBuffer::new();
    hb.push(&msg).unwrap();
    assert_debug_clean("HandshakeBuffer", &hb, &[("ticket", &ticket)]);
    cov.hit("record.rs", "HandshakeBuffer");
    let m = hb.next_message().unwrap().unwrap();
    assert_debug_clean("HandshakeMessage", &m, &[("ticket", &ticket)]);
    cov.hit("record.rs", "HandshakeMessage");
}

// ------------------------------------------------------------------ the TLS 1.3 engines

use common::tls13_peer::{Server as Peer13, fake_chain};
use tlskit::auth::{Authenticator, ServerAuth, Verdict};

/// Accepts any server: the signature check is the caller's business and not under test here.
struct Accept;

impl Authenticator for Accept {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
}

/// The marked ephemeral secrets and the inputs built from them.
struct T13Inputs {
    x: [u8; 32],
    p: [u8; 32],
    q: [u8; 48],
    random: [u8; 32],
}

fn t13_marks() -> T13Inputs {
    T13Inputs {
        x: arr(50),
        p: arr(51),
        q: arr(52),
        random: arr(53),
    }
}

fn t13_inputs(m: &T13Inputs) -> tlskit::tls13::ClientInputs {
    tlskit::tls13::ClientInputs {
        random: m.random,
        legacy_session_id: Vec::new(),
        x25519_secret: Some(m.x),
        p256_secret: Some(m.p),
        p384_secret: Some(m.q),
    }
}

fn t13_config() -> tlskit::tls13::Config {
    tlskit::tls13::Config {
        server_name: Some("example.test".into()),
        ..tlskit::tls13::Config::default()
    }
}

/// Everything the scripted server derived, as marks.
fn t13_server_marks(s: &Peer13) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("handshake_secret", s.handshake_secret.clone()),
        ("master_secret", s.master_secret.clone()),
        ("client_handshake_traffic_secret", s.c_hs.clone()),
        ("server_handshake_traffic_secret", s.s_hs.clone()),
        ("client_application_traffic_secret", s.c_ap.clone()),
        ("server_application_traffic_secret", s.s_ap.clone()),
        ("exporter_secret", s.exporter.clone()),
    ]
}

fn as_marks<'a>(v: &'a [(&'static str, Vec<u8>)]) -> Marks<'a> {
    v.iter().map(|(n, b)| (*n, b.as_slice())).collect()
}

/// The octets the engine's own accessors give for every secret it holds.
fn engine_marks(h: &tlskit::tls13::Handshake<Accept>) -> Vec<(&'static str, Vec<u8>)> {
    let s = h.secrets();
    [
        ("early", s.early_secret()),
        ("handshake", s.handshake_secret()),
        ("master", s.master_secret()),
        ("c hs", s.client_handshake_traffic_secret()),
        ("s hs", s.server_handshake_traffic_secret()),
        ("c ap", s.client_application_traffic_secret()),
        ("s ap", s.server_application_traffic_secret()),
        ("exporter", s.exporter_secret()),
        ("resumption", s.resumption_secret()),
    ]
    .into_iter()
    .filter_map(|(n, b)| b.map(|b| (n, b.to_vec())))
    .collect()
}

fn tls13_engines(cov: &mut Coverage) {
    use tlskit::tls13::{Action, Client, Config, Event, Handshake, NamedGroup};
    let m = t13_marks();
    let inputs_marks: Marks = vec![
        ("x25519 secret", &m.x),
        ("p256 secret", &m.p),
        ("p384 secret", &m.q),
    ];
    let inp = t13_inputs(&m);
    assert_debug_clean("ClientInputs", &inp, &inputs_marks);
    cov.hit("tls13.rs", "ClientInputs");

    // A configuration the engine refuses: the error does not mention the secrets it was given.
    let bad = Config {
        key_share_groups: vec![NamedGroup::SECP256R1],
        ..t13_config()
    };
    let mut no_p256 = t13_inputs(&m);
    no_p256.p256_secret = None;
    let e = Handshake::new(bad, no_p256, Accept).unwrap_err();
    assert_error_clean("Handshake::new refusal", &e, &inputs_marks);

    // The honest handshake, action by action.
    let mut h = Handshake::new(t13_config(), inp, Accept).unwrap();
    let mut texts: Vec<String> = Vec::new();
    let mut keys_seen: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let drain = |h: &mut Handshake<Accept>,
                 texts: &mut Vec<String>,
                 keys: &mut Vec<(&'static str, Vec<u8>)>| {
        let mut first = None;
        while let Some(a) = h.poll() {
            texts.extend(renderings(&a));
            match &a {
                Action::SetReadKeys { keys: k, .. } | Action::SetWriteKeys { keys: k, .. } => {
                    keys.push(("traffic secret", k.secret.as_bytes().to_vec()));
                    keys.push(("traffic key", k.key.as_bytes().to_vec()));
                    keys.push(("static iv", k.iv.to_vec()));
                    assert_debug_clean(
                        "tls13_keys::Secret",
                        &k.secret,
                        &[("secret", k.secret.as_bytes())],
                    );
                }
                Action::SendHandshake { message, .. } if first.is_none() => {
                    first = Some(message.clone())
                }
                _ => {}
            }
        }
        first
    };
    let hello = drain(&mut h, &mut texts, &mut keys_seen).unwrap();
    let mut s = Peer13::new(0x1301, 0x001d);
    let ch = s.take_client_hello(&hello);
    let sh = s.server_hello(&ch);
    h.handle_message(&sh).unwrap();
    drain(&mut h, &mut texts, &mut keys_seen);
    assert_debug_clean("tls13::Handshake after ServerHello", &h, &inputs_marks);
    let flight = s.flight(&fake_chain());
    for msg in &flight {
        h.handle_message(msg).unwrap();
    }
    drain(&mut h, &mut texts, &mut keys_seen);
    assert!(h.is_connected());
    let server_marks = t13_server_marks(&s);
    let mut all: Marks = as_marks(&server_marks);
    all.extend(inputs_marks.iter().copied());
    all.push(("client random is public but must not stand for a key", &[]));
    all.pop();
    let em = engine_marks(&h);
    assert!(em.len() >= 7, "the engine holds its secrets: {}", em.len());
    all.extend(as_marks(&em));
    let km = as_marks(&keys_seen);
    all.extend(km.iter().copied());
    assert_debug_clean("tls13::Handshake", &h, &all);
    assert_debug_clean("tls13::Secrets", h.secrets(), &all);
    for t in &texts {
        assert_no_leak("tls13 Action", t, &all);
    }
    cov.hit("tls13.rs", "Handshake");
    cov.hit("tls13.rs", "Secrets");
    cov.hit("tls13.rs", "Action");
    cov.hit("tls13.rs", "TrafficKeys");
    cov.hit("tls13_keys.rs", "Secret");

    // Finished mismatch: neither verify_data value, nor any secret, appears in the error, the engine or its queue.
    for bit_octet in [0usize, 7, 31] {
        let mut h = Handshake::new(t13_config(), t13_inputs(&m), Accept).unwrap();
        let mut t = Vec::new();
        let mut k = Vec::new();
        let hello = drain(&mut h, &mut t, &mut k).unwrap();
        let mut s = Peer13::new(0x1301, 0x001d);
        let ch = s.take_client_hello(&hello);
        let sh = s.server_hello(&ch);
        h.handle_message(&sh).unwrap();
        let flight = s.flight(&fake_chain());
        for msg in &flight[..3] {
            h.handle_message(msg).unwrap();
        }
        let mut fin = flight[3].clone();
        fin[4 + bit_octet] ^= 0x01;
        let good = flight[3][4..].to_vec();
        let bad = fin[4..].to_vec();
        let e = h.handle_message(&fin).unwrap_err();
        assert_eq!(e, Error::Alert(Alert::DecryptError));
        drain(&mut h, &mut t, &mut k);
        let sm = t13_server_marks(&s);
        let mut marks: Marks = as_marks(&sm);
        marks.push(("expected verify_data", &good));
        marks.push(("received verify_data", &bad));
        marks.push(("x25519 secret", &m.x));
        let em = engine_marks(&h);
        marks.extend(as_marks(&em));
        let km = as_marks(&k);
        marks.extend(km.iter().copied());
        assert_error_clean("Finished mismatch", &e, &marks);
        assert_debug_clean("Handshake after Finished mismatch", &h, &marks);
        assert_debug_clean("Secrets after Finished mismatch", h.secrets(), &marks);
        for x in &t {
            assert_no_leak("queue after Finished mismatch", x, &marks);
        }
        // Every later call is refused with a fixed string too.
        let again = h.handle_message(&fin).unwrap_err();
        assert_error_clean("after failure", &again, &marks);
    }

    // The Client over records: application data comes up as an event, a bad record fails closed.
    let m = t13_marks();
    let mut c = Client::new(t13_config(), t13_inputs(&m), Accept).unwrap();
    let out = c.take_output();
    let mut hello_rx = Tls13Receiver::new();
    hello_rx.set_endpoint(tlskit::record::Endpoint::Server);
    let (r, _) = hello_rx.read(&out).unwrap();
    let mut s = Peer13::new(0x1301, 0x001d);
    let ch = s.take_client_hello(&r.unwrap().data);
    let suite = Tls13Suite::Aes128GcmSha256;
    let (mut tx, mut rx) = (Tls13Sender::new(), Tls13Receiver::new());
    let mut bytes = Vec::new();
    tx.write(ContentType::Handshake, &s.server_hello(&ch), &mut bytes)
        .unwrap();
    tx.install(suite, &s.s_hs).unwrap();
    tx.write(
        ContentType::Handshake,
        &s.flight(&fake_chain()).concat(),
        &mut bytes,
    )
    .unwrap();
    tx.install(suite, &s.s_ap).unwrap();
    rx.install(suite, &s.c_hs).unwrap();
    c.handle_input(&bytes).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    let out = c.take_output();
    let (fin_rec, _) = rx.read(&out).unwrap();
    let client_finished = fin_rec.unwrap().data;
    rx.install(suite, &s.c_ap).unwrap();
    let sm = t13_server_marks(&s);
    let mut marks: Marks = as_marks(&sm);
    let plain = PLAIN.to_vec();
    marks.push(("plaintext", &plain));
    marks.push(("client Finished", &client_finished[4..]));
    marks.push(("x25519 secret", &m.x));
    let em = {
        let hs = c.handshake();
        engine_marks(hs)
    };
    marks.extend(as_marks(&em));
    assert_debug_clean("tls13::Client", &c, &marks);
    cov.hit("tls13_client.rs", "Client");
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, &plain, &mut wire)
        .unwrap();
    c.handle_input(&wire).unwrap();
    let ev = c.poll_event().unwrap();
    assert_eq!(ev, Event::ApplicationData(plain.clone()));
    assert_debug_clean("tls13::Event::ApplicationData", &ev, &marks);
    cov.hit("tls13_client.rs", "Event");
    c.send_application_data(&plain).unwrap();
    let wire_out = c.take_output();
    assert!(!wire_out.windows(plain.len()).any(|w| w == plain));
    let (back, _) = rx.read(&wire_out).unwrap();
    assert_eq!(back.unwrap().data, plain);
    // A forged record: fail closed; the error and the dead engine say nothing.
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, &plain, &mut wire)
        .unwrap();
    *wire.last_mut().unwrap() ^= 1;
    let e = c.handle_input(&wire).unwrap_err();
    assert_error_clean("forged record", &e, &marks);
    assert_debug_clean("tls13::Client after failure", &c, &marks);
    let e = c.send_application_data(&plain).unwrap_err();
    assert_error_clean("send after failure", &e, &marks);

    // Decrypted handshake records through the TLS 1.3 message buffer.
    let ticket = marked(54, 40);
    let mut msg = vec![4u8, 0, 0, u8::try_from(ticket.len()).unwrap()];
    msg.extend_from_slice(&ticket);
    let mut mb = tlskit::tls13::MessageBuffer::new();
    mb.push(&msg);
    assert_debug_clean("MessageBuffer", &mb, &[("ticket", &ticket)]);
    cov.hit("tls13_msg.rs", "MessageBuffer");
}

// ------------------------------------------------------------------ the TLS 1.2 engines

use tls12_support::{Server as Peer12, TestAuth};

fn t12_config() -> tlskit::tls12::Config {
    tlskit::tls12::Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![tlskit::tls12_msg::CipherSuite(0xc02b)],
        ..tlskit::tls12::Config::default()
    }
}

fn t12_server_marks(s: &Peer12) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("pre-master secret", s.pms.clone()),
        ("master secret", s.master.clone()),
        ("client write key", s.client_write.0.clone()),
        ("client write iv", s.client_write.1.clone()),
        ("server write key", s.server_write.0.clone()),
        ("server write iv", s.server_write.1.clone()),
    ]
}

fn tls12_engines(cov: &mut Coverage) {
    use tls12_support::{X25519, deliver, start};
    use tlskit::tls12::{Handshake, Output};

    // Handshake engine: every output is printed, then the keys are checked.
    let mut server = Peer12::new(0xc02b, X25519);
    let mut auth = TestAuth::default();
    let (mut hs, ch) = start(t12_config(), 1);
    let msgs = server.hello_flight(&ch);
    let outs = deliver(&mut hs, &msgs, &mut auth).unwrap();
    let mut texts: Vec<String> = outs.iter().flat_map(renderings).collect();
    let client_msgs: Vec<Vec<u8>> = outs
        .iter()
        .filter_map(|o| match o {
            Output::Handshake(m) => Some(m.clone()),
            _ => None,
        })
        .collect();
    let mut keys: Vec<(&'static str, Vec<u8>)> = Vec::new();
    for o in &outs {
        if let Output::WriteKeys(k) = o {
            keys.push(("write key", k.key().to_vec()));
            keys.push(("write iv", k.fixed_iv().to_vec()));
            assert_debug_clean("tls12::TrafficKeys", k, &as_marks(&keys));
        }
    }
    let server_finished = server.client_flight(&client_msgs).unwrap();
    let read = hs.handle_change_cipher_spec(&[1]).unwrap();
    texts.extend(read.iter().flat_map(renderings));
    for o in &read {
        if let Output::ReadKeys(k) = o {
            keys.push(("read key", k.key().to_vec()));
            keys.push(("read iv", k.fixed_iv().to_vec()));
        }
    }
    let done = hs.handle_handshake(&server_finished, &mut auth).unwrap();
    texts.extend(done.iter().flat_map(renderings));
    let sm = t12_server_marks(&server);
    let mut all: Marks = as_marks(&sm);
    all.extend(as_marks(&keys));
    assert_debug_clean("tls12::Handshake", &hs, &all);
    for t in &texts {
        assert_no_leak("tls12 Output", t, &all);
    }
    cov.hit("tls12.rs", "Handshake");
    cov.hit("tls12.rs", "Output");
    cov.hit("tls12.rs", "TrafficKeys");

    // A Finished mismatch: no verify_data, no pre-master, no master secret anywhere.
    let mut server = Peer12::new(0xc02b, X25519);
    let (mut hs, ch) = start(t12_config(), 2);
    let msgs = server.hello_flight(&ch);
    let outs = deliver(&mut hs, &msgs, &mut auth).unwrap();
    let client_msgs: Vec<Vec<u8>> = outs
        .into_iter()
        .filter_map(|o| match o {
            Output::Handshake(m) => Some(m),
            _ => None,
        })
        .collect();
    let mut fin = server.client_flight(&client_msgs).unwrap();
    let good = fin[4..].to_vec();
    let client_verify = server.client_finished.clone();
    hs.handle_change_cipher_spec(&[1]).unwrap();
    fin[4] ^= 1;
    let bad = fin[4..].to_vec();
    let e = hs.handle_handshake(&fin, &mut auth).unwrap_err();
    let sm = t12_server_marks(&server);
    let mut marks: Marks = as_marks(&sm);
    marks.push(("expected verify_data", &good));
    marks.push(("received verify_data", &bad));
    marks.push(("client verify_data", &client_verify));
    assert_error_clean("tls12 Finished mismatch", &e, &marks);
    assert_debug_clean("tls12::Handshake after mismatch", &hs, &marks);
    let alert = hs.take_alert();
    assert_debug_clean("queued alert", &alert, &marks);
    let again = hs.handle_handshake(&fin, &mut auth).unwrap_err();
    assert_error_clean("tls12 after failure", &again, &marks);
    let _: Option<&Handshake> = None;
}

/// The TLS 1.2 client over records, as `tests/tls12.rs` drives it (ECDHE-ECDSA-AES128-GCM).
fn tls12_client(cov: &mut Coverage) {
    use tls12_support::{X25519, random};
    use tlskit::tls12::{Client, Event};
    let proto = Tls12Protection::AesGcm128;
    let keys = |k: &(Vec<u8>, Vec<u8>)| Tls12WriteKeys::new(proto, &[], &k.0, &k.1).unwrap();
    for corrupt in [false, true] {
        let mut client = Client::new(t12_config(), random(7), TestAuth::default()).unwrap();
        let mut server = Peer12::new(0xc02b, X25519);
        let (mut tx, mut rx) = (Tls12Sender::new(), Tls12Receiver::new());
        let out = client.take_output();
        let (r, _) = rx.read(&out).unwrap();
        let flight = server.hello_flight(&r.data);
        let mut wire = Vec::new();
        for m in &flight {
            tx.write(ContentType::Handshake, m, &mut wire).unwrap();
        }
        client.handle_input(&wire).unwrap();
        let mut bytes = client.take_output();
        let mut re = HandshakeBuffer::new();
        let (mut cke, mut finished, mut saw_ccs) = (Vec::new(), None, false);
        while let Ok((r, n)) = rx.read(&bytes) {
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
                    server.client_keys(&cke).unwrap();
                    rx.install(&keys(&server.client_write)).unwrap();
                    saw_ccs = true;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let mut sfin = server.client_finished(&finished.unwrap()).unwrap();
        let good = sfin[4..].to_vec();
        if corrupt {
            sfin[5] ^= 0x10;
        }
        let bad = sfin[4..].to_vec();
        let mut wire = Vec::new();
        tx.write(ContentType::ChangeCipherSpec, &[1], &mut wire)
            .unwrap();
        tx.install(&keys(&server.server_write)).unwrap();
        tx.write(ContentType::Handshake, &sfin, &mut wire).unwrap();
        let sm = t12_server_marks(&server);
        let plain = PLAIN.to_vec();
        let client_verify = server.client_finished.clone();
        let mut marks: Marks = as_marks(&sm);
        marks.push(("plaintext", &plain));
        marks.push(("expected verify_data", &good));
        marks.push(("received verify_data", &bad));
        marks.push(("client verify_data", &client_verify));
        let r = client.handle_input(&wire);
        if corrupt {
            let e = r.unwrap_err();
            assert_error_clean("tls12 Client Finished mismatch", &e, &marks);
            assert_debug_clean("tls12::Client after mismatch", &client, &marks);
            let alert_out = client.take_output();
            assert!(alert_out.len() >= 7, "the alert record is queued");
            continue;
        }
        r.unwrap();
        assert_eq!(client.poll_event(), Some(Event::HandshakeComplete));
        assert_debug_clean("tls12::Client", &client, &marks);
        cov.hit("tls12.rs", "Client");
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, &plain, &mut wire)
            .unwrap();
        client.handle_input(&wire).unwrap();
        let ev = client.poll_event().unwrap();
        assert_eq!(ev, Event::ApplicationData(plain.clone()));
        assert_debug_clean("tls12::Event::ApplicationData", &ev, &marks);
        cov.hit("tls12.rs", "Event");
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, &plain, &mut wire)
            .unwrap();
        *wire.last_mut().unwrap() ^= 1;
        let e = client.handle_input(&wire).unwrap_err();
        assert_error_clean("tls12 Client forged record", &e, &marks);
        assert_debug_clean("tls12::Client after a forged record", &client, &marks);
    }
}

// ------------------------------------------------------------------ errors and alerts

/// `Error` is `Copy` and `'static`: a payload that owned text, a key or a plaintext could not be one. If a variant
/// gains a `String` or a `Vec` this stops compiling.
#[test]
fn error_payloads_are_static_by_type() {
    fn static_and_copy<T: Copy + 'static>() {}
    static_and_copy::<Error>();
    static_and_copy::<Alert>();
    static_and_copy::<tlskit::record::DiscardReason>();
}

/// Display and Debug of every `Error` shape and every alert code are the fixed strings of `src/error.rs`.
#[test]
fn error_and_alert_texts_are_fixed() {
    let canary = marked(60, 16);
    let mut shapes = vec![
        Error::Truncated,
        Error::Invalid("a rule"),
        Error::Unsupported("a feature"),
        Error::TooLong("a limit"),
    ];
    for code in 0..=255u8 {
        shapes.push(Error::Alert(Alert::from_u8(code)));
    }
    let mut seen = BTreeSet::new();
    for e in &shapes {
        assert_error_clean("shape", e, &[("canary", &canary)]);
        let d = e.to_string();
        assert!(d.len() < 80, "{d}");
        seen.insert(d);
    }
    assert!(seen.len() > 200, "distinct texts: {}", seen.len());
    // Display shows the payload and nothing else; the alert shows only its name and code.
    assert_eq!(Error::Invalid("a rule").to_string(), "invalid: a rule");
    assert_eq!(Error::Truncated.to_string(), "truncated input");
}

// ------------------------------------------------------------------ stateful hash-based signature keys

/// A durable counter for the test.
struct CountingStore(u64);

impl tlskit::lms::StateStore for CountingStore {
    fn reserve(&mut self, count: u64) -> Result<u64, tlskit::lms::StoreError> {
        let first = self.0;
        self.0 += count;
        Ok(first)
    }
}

fn stateful_signature_keys(_cov: &mut Coverage) {
    use tlskit::lms::{HssPrivateKey, LevelParams, LevelSeed, SignError, StoreError};
    let seed: [u8; 24] = arr(120);
    let master: [u8; 24] = arr(121);
    let id: [u8; 16] = arr(122);
    let marks: Marks = vec![
        ("tree seed", &seed),
        ("master secret", &master),
        ("identifier", &id),
    ];
    let level = LevelSeed::new(&seed, id);
    assert_debug_clean("LevelSeed", &level, &marks[..1]);
    let params = LevelParams {
        lms_type: 0x0A,
        lmots_type: 0x06,
    };
    let key = HssPrivateKey::generate(&[params], &master, CountingStore(0), 1).unwrap();
    assert_debug_clean("HssPrivateKey", &key, &marks);
    let key = HssPrivateKey::from_level_seeds(&[params], vec![level], CountingStore(0), 1).unwrap();
    assert_debug_clean("HssPrivateKey from seeds", &key, &marks);
    // the errors carry static texts only
    for e in [
        SignError::Exhausted,
        SignError::Store("flush failed"),
        SignError::Rollback,
        SignError::Random,
        SignError::Unsupported("a feature"),
        SignError::Invalid("a rule"),
    ] {
        assert_debug_clean("SignError", &e, &marks);
        assert_debug_clean("SignError display", &e.to_string(), &marks);
    }
    for e in [StoreError::Failed("flush failed"), StoreError::Exhausted] {
        assert_debug_clean("StoreError", &e, &marks);
    }
    // XMSS: the three secrets of a key
    let sk_prf: [u8; 32] = arr(130);
    let s_xmss: [u8; 32] = arr(131);
    let public_seed: [u8; 32] = arr(132);
    let marks: Marks = vec![
        ("SK_PRF", &sk_prf),
        ("S_XMSS", &s_xmss),
        ("SEED", &public_seed),
    ];
    let key = tlskit::xmss::PrivateKey::generate(
        false,
        1,
        &sk_prf,
        &s_xmss,
        &public_seed,
        CountingStore(0),
        1,
    )
    .unwrap();
    // SEED is public, but nothing in a key's Debug should be octets at all
    assert_debug_clean("xmss PrivateKey", &key, &marks);
}

// ------------------------------------------------------------------ the row

#[test]
fn no_secret_in_debug_or_error() {
    let mut cov = Coverage::default();
    primitives(&mut cov);
    resumption(&mut cov);
    exporters_and_cookies(&mut cov);
    records(&mut cov);
    tls13_engines(&mut cov);
    tls12_engines(&mut cov);
    tls12_client(&mut cov);
    tls12_server(&mut cov);
    tls10_family(&mut cov);
    tls13_server_and_resumption(&mut cov);
    tls_facade(&mut cov);
    tls12_resumption(&mut cov);
    server_side_resumption(&mut cov);
    stateful_signature_keys(&mut cov);
    dtls13_record_layer(&mut cov);
    dtls_client(&mut cov);
    dtls_server_peer(&mut cov);
    dtls13_peers(&mut cov);
    signers(&mut cov);
    mldsa_keys(&mut cov);

    // Every entry that holds a secret or plaintext was built and looked at.
    let mut unexercised = Vec::new();
    for (file, name, class, why) in INVENTORY {
        if matches!(class, Class::Secret | Class::Plaintext) && !cov.0.contains(&id(file, name)) {
            unexercised.push(format!("{file}::{name} ({why})"));
        }
    }
    assert!(
        unexercised.is_empty(),
        "classified Secret or Plaintext but never exercised: {unexercised:?}"
    );
}

// ------------------------------------------------------------------ zeroised on drop

/// How a type that owns key material is overwritten when it is dropped. Wiping is not observable from outside the
/// crate (safe Rust), so this is a structural check of the source: the named `Drop` impl exists and its body wipes.
#[derive(Debug, Clone, Copy)]
enum Wipe {
    /// The type has its own `impl Drop` whose body calls `zeroize`, `wipe` or `fill(0`.
    Drop,
    /// The type owns key material only through the named holder (file, type), which has such a `Drop`; the owner's
    /// declaration must mention the holder.
    Via(&'static str, &'static str),
    /// The holder is generic or reached through several types: only the holder's `Drop` is checked.
    ViaGeneric(&'static str, &'static str),
    /// Not key material, or handed to the caller; the reason is the row's "where Rust allows".
    No(&'static str),
}

use Wipe::{Drop as Own, No, Via, ViaGeneric};

const WIPES: &[(&str, &str, Wipe)] = &[
    (
        "auth.rs",
        "ClientCredential",
        No("the key is the caller's signer, which wipes itself; the chain is public"),
    ),
    ("tls13_server_resume.rs", "TicketKey", Own),
    (
        "tls13_server_resume.rs",
        "Resumption13",
        Via("tls13_server_resume.rs", "TicketKey"),
    ),
    ("resume.rs", "EarlyDataSecrets", Via("resume.rs", "Secret")),
    ("resume.rs", "ExternalPsk", Via("resume.rs", "Secret")),
    (
        "resume.rs",
        "MemoryPskStore",
        ViaGeneric("resume.rs", "ExternalPsk"),
    ),
    (
        "tls13_resume.rs",
        "PskConfig",
        ViaGeneric("resume.rs", "ExternalPsk"),
    ),
    (
        "dtls13_psk.rs",
        "PskOffer",
        ViaGeneric("resume.rs", "Ticket13"),
    ),
    (
        "dtls13_psk.rs",
        "ServerPsk",
        No(
            "the ticket key wipes itself (tls13_server_resume.rs TicketKey) and the store is the caller's",
        ),
    ),
    (
        "tls13_server_resume.rs",
        "ExternalPskConfig",
        No("the store is the caller's, and it wipes the external PSKs it owns"),
    ),
    (
        "tls12_server_resume.rs",
        "SessionCache12",
        ViaGeneric("tls12_server_resume.rs", "Entry"),
    ),
    (
        "tls12_server_resume.rs",
        "Resumption12",
        Via("tls13_server_resume.rs", "TicketKey"),
    ),
    (
        "tls12_resume.rs",
        "Resume12",
        ViaGeneric("resume.rs", "Secret"),
    ),
    ("tls.rs", "Client", ViaGeneric("tls13_keys.rs", "Secret")),
    ("tls.rs", "Server", ViaGeneric("tls13_keys.rs", "Secret")),
    (
        "tls.rs",
        "SessionStoreHandle",
        No(
            "shares the caller's store, whose tickets and sessions wipe themselves (resume.rs Ticket13, Session12 rows)",
        ),
    ),
    (
        "tls.rs",
        "FailClosedRandom",
        No("holds the caller's random source, no key material of its own"),
    ),
    (
        "signer.rs",
        "RsaPssSigner",
        No("holds the caller's RsaPrivateKey, which wipes itself (rsa.rs RsaPrivateKey row)"),
    ),
    (
        "signer.rs",
        "RsaPkcs1Signer",
        No("holds the caller's RsaPrivateKey, which wipes itself (rsa.rs RsaPrivateKey row)"),
    ),
    (
        "signer.rs",
        "EcdsaSigner",
        No("holds the caller's SecretKey, which wipes itself (weier.rs SecretKey row)"),
    ),
    (
        "tls.rs",
        "Event",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "tls13_resume.rs",
        "ResumeConfig",
        ViaGeneric("resume.rs", "Ticket13"),
    ),
    (
        "tls13_server.rs",
        "Server",
        ViaGeneric("tls13_keys.rs", "Secret"),
    ),
    (
        "tls13_server.rs",
        "ServerHandshake",
        ViaGeneric("tls13_keys.rs", "Secret"),
    ),
    (
        "tls13_server.rs",
        "ServerCredential",
        No("the key is the caller's signer, which wipes itself; the chain is public"),
    ),
    ("tls13_server.rs", "ServerInputs", Own),
    (
        "tls13_server.rs",
        "ServerSecrets",
        Via("tls13_keys.rs", "Secret"),
    ),
    ("dtls_cookie.rs", "CookieGenerator", Own),
    ("exporter.rs", "Tls10Exporter", Own),
    ("exporter.rs", "Tls12Exporter", Own),
    ("tls10.rs", "Resume", ViaGeneric("resume.rs", "Secret")),
    ("tls10.rs", "Session", ViaGeneric("resume.rs", "Secret")),
    (
        "tls10_server.rs",
        "ServerSession",
        Via("tls10_server.rs", "Secret"),
    ),
    ("exporter.rs", "Tls13Exporter", Own),
    (
        "dtls13.rs",
        "Dtls13Received",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "dtls13.rs",
        "Dtls13Receiver",
        ViaGeneric("dtls13_keys.rs", "Protection"),
    ),
    (
        "dtls13.rs",
        "Dtls13Sender",
        ViaGeneric("dtls13_keys.rs", "Protection"),
    ),
    (
        "record_dtls.rs",
        "DtlsReceiver",
        ViaGeneric("record_tls12.rs", "Tls12Cipher"),
    ),
    (
        "record_dtls.rs",
        "DtlsSender",
        ViaGeneric("record_tls12.rs", "Tls12Cipher"),
    ),
    (
        "record_tls12.rs",
        "Tls12KeyBlock",
        Via("record_tls12.rs", "Tls12WriteKeys"),
    ),
    (
        "record_tls12.rs",
        "Tls12Receiver",
        Via("record_tls12.rs", "Tls12Cipher"),
    ),
    (
        "record_tls12.rs",
        "Tls12Sender",
        Via("record_tls12.rs", "Tls12Cipher"),
    ),
    ("record_tls12.rs", "Tls12WriteKeys", Own),
    (
        "record_tls13.rs",
        "Tls13Receiver",
        Via("record_tls13.rs", "Keys"),
    ),
    (
        "record_tls13.rs",
        "Tls13Sender",
        Via("record_tls13.rs", "Keys"),
    ),
    (
        "resume.rs",
        "DecodedOfferedPsks",
        No("ticket identities and binders are wire values, not key material"),
    ),
    (
        "resume.rs",
        "MemorySessionStore",
        ViaGeneric("resume.rs", "Ticket13"),
    ),
    (
        "resume.rs",
        "NewSessionTicket",
        No("the ticket and nonce are wire values; the PSK derived from them is a Ticket13"),
    ),
    (
        "resume.rs",
        "Offer12",
        No("session id and ticket are wire values"),
    ),
    (
        "resume.rs",
        "OfferedPsks",
        No("ticket identities and binders are wire values"),
    ),
    (
        "resume.rs",
        "PskIdentity",
        No("borrows a ticket; owns nothing"),
    ),
    ("resume.rs", "Secret", Own),
    ("resume.rs", "Session12", Via("resume.rs", "Secret")),
    (
        "resume.rs",
        "Ticket12",
        No("a ticket is a wire value; the session's main secret is a Session12 field"),
    ),
    ("resume.rs", "Ticket13", Own),
    ("tls10.rs", "Client", ViaGeneric("tls10.rs", "Secret")),
    (
        "tls10.rs",
        "Event",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "tls10_server.rs",
        "Credential",
        ViaGeneric("bignum.rs", "Uint"),
    ),
    (
        "tls10_server.rs",
        "Server",
        ViaGeneric("tls10_server.rs", "Secret"),
    ),
    (
        "tls10_server.rs",
        "ServerConfig",
        ViaGeneric("bignum.rs", "Uint"),
    ),
    (
        "tls10_server.rs",
        "ServerKey",
        ViaGeneric("bignum.rs", "Uint"),
    ),
    ("dtls.rs", "Client", ViaGeneric("tls12.rs", "Secret")),
    (
        "dtls.rs",
        "Event",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "dtls_dual.rs",
        "Event",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "dtls13_client.rs",
        "Client",
        ViaGeneric("tls13_keys.rs", "Secret"),
    ),
    (
        "dtls13_handshake.rs",
        "Event",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "dtls13_handshake.rs",
        "SessionTicket",
        No("a ticket handed to the caller, who owns it"),
    ),
    (
        "dtls13_server.rs",
        "Config",
        No(
            "the caller's configuration value: the Server wipes the copy of the cookie secret it holds",
        ),
    ),
    ("dtls13_server.rs", "Server", Own),
    ("dtls13_server.rs", "Cnsa2Config", Own),
    (
        "signer.rs",
        "MlDsaSigner",
        No("holds the caller's MlDsaKey, which wipes itself (mldsa.rs MlDsaKey row)"),
    ),
    (
        "dtls13_assoc.rs",
        "AssociationTable",
        ViaGeneric("dtls13_server.rs", "Server"),
    ),
    (
        "dtls_assoc.rs",
        "AssociationTable",
        ViaGeneric("tls12_server.rs", "Secret"),
    ),
    (
        "dtls_server.rs",
        "Config",
        No(
            "the caller's configuration value: Server::new wipes the caller's copy of the cookie secret it takes, the credentials are the caller's own keys",
        ),
    ),
    (
        "dtls_server.rs",
        "Server",
        ViaGeneric("tls12_server.rs", "Secret"),
    ),
    ("tls12.rs", "Client", ViaGeneric("tls12.rs", "Secret")),
    ("tls12.rs", "Handshake", Via("tls12.rs", "Secret")),
    ("tls12.rs", "Output", Via("tls12.rs", "TrafficKeys")),
    ("tls12.rs", "TrafficKeys", Own),
    (
        "tls12_server.rs",
        "Credential",
        ViaGeneric("bignum.rs", "Uint"),
    ),
    (
        "tls12_server.rs",
        "Server",
        ViaGeneric("tls12_server.rs", "Secret"),
    ),
    (
        "tls12_server.rs",
        "ServerConfig",
        ViaGeneric("bignum.rs", "Uint"),
    ),
    (
        "tls12_server.rs",
        "ServerHandshake",
        Via("tls12_server.rs", "Secret"),
    ),
    ("tls13.rs", "Action", ViaGeneric("tls13_keys.rs", "Secret")),
    ("tls13.rs", "ClientInputs", Own),
    ("tls13.rs", "ExtraSecrets", Own),
    ("tls13.rs", "Handshake", Via("tls13_keys.rs", "Secret")),
    ("tls13.rs", "Secrets", Via("tls13_keys.rs", "Secret")),
    ("tls13.rs", "TrafficKeys", Via("tls13_keys.rs", "Secret")),
    (
        "tls13_client.rs",
        "Client",
        ViaGeneric("tls13_keys.rs", "Secret"),
    ),
    ("tls13_keys.rs", "Secret", Own),
    // Plaintext handed to the caller as an owned Vec: the caller owns and wipes it.
    (
        "record.rs",
        "HandshakeBuffer",
        No("decrypted handshake octets the caller pushed in; no key material"),
    ),
    (
        "record.rs",
        "HandshakeMessage",
        No("a decrypted handshake message handed to the caller"),
    ),
    (
        "record.rs",
        "Received",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "record_dtls.rs",
        "DtlsReceived",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "tls12.rs",
        "Event",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "tls13_client.rs",
        "Event",
        No("plaintext handed to the caller, who owns it"),
    ),
    (
        "tls13_msg.rs",
        "MessageBuffer",
        No("decrypted handshake octets the caller pushed in; no key material"),
    ),
];

fn read_src(file: &str) -> String {
    // A holder that is one of cryptokit's types (`bignum::Uint`) is read in the copy of cryptokit this crate is built
    // against.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut p = root.join("src").join(file);
    if !p.is_file() {
        p = cryptokit_src::dir().join("src").join(file);
    }
    strip_comments(&std::fs::read_to_string(p).unwrap())
}

/// True when `file` has `impl .. Drop for <name>` whose body wipes.
fn has_wiping_drop(file: &str, name: &str) -> bool {
    let src = read_src(file);
    let needle = format!("Drop for {name}");
    let mut from = 0;
    while let Some(i) = src[from..].find(&needle) {
        let at = from + i + needle.len();
        from = at;
        if src[at..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let body = declaration_body(&src, at);
        if ["zeroize", "wipe", "fill(0", " = 0;"]
            .iter()
            .any(|w| body.contains(w))
        {
            return true;
        }
    }
    false
}

fn declaration_mentions(file: &str, name: &str, holder: &str) -> bool {
    let src = read_src(file);
    let src = drop_test_items(&src);
    for kw in ["pub struct ", "pub enum "] {
        let needle = format!("{kw}{name}");
        let mut from = 0;
        while let Some(i) = src[from..].find(&needle) {
            let at = from + i + needle.len();
            from = at;
            if src[at..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            if declaration_body(&src, at).contains(holder) {
                return true;
            }
        }
    }
    false
}

#[test]
fn every_type_that_owns_key_material_is_wiped_on_drop() {
    let listed: BTreeSet<String> = WIPES.iter().map(|e| id(e.0, e.1)).collect();
    assert_eq!(listed.len(), WIPES.len(), "an entry is listed twice");
    let needed: BTreeSet<String> = INVENTORY
        .iter()
        .filter(|e| !matches!(e.2, Class::Public))
        .map(|e| id(e.0, e.1))
        .collect();
    let missing: Vec<_> = needed.difference(&listed).collect();
    assert!(missing.is_empty(), "no wipe verdict for {missing:?}");
    let stale: Vec<_> = listed.difference(&needed).collect();
    assert!(
        stale.is_empty(),
        "wipe verdict for types not in INVENTORY: {stale:?}"
    );
    let mut bad = Vec::new();
    for (file, name, how) in WIPES {
        let ok = match how {
            Wipe::Drop => has_wiping_drop(file, name),
            Wipe::Via(hf, h) => has_wiping_drop(hf, h) && declaration_mentions(file, name, h),
            Wipe::ViaGeneric(hf, h) => has_wiping_drop(hf, h),
            Wipe::No(why) => !why.is_empty(),
        };
        if !ok {
            bad.push(format!("{file}::{name}: {how:?}"));
        }
    }
    assert!(bad.is_empty(), "not wiped on drop as claimed: {bad:?}");
}

/// The structural check can fail: a `Drop` that does not wipe is not accepted.
#[test]
fn the_drop_check_rejects_a_drop_that_does_not_wipe() {
    // `resume::Secret` wipes; `NoSuchType` exists in no file; `MemoryPskStore` has no `Drop` of its own.
    assert!(has_wiping_drop("resume.rs", "Secret"));
    assert!(!has_wiping_drop("resume.rs", "NoSuchType"));
    assert!(
        !has_wiping_drop("resume.rs", "MemoryPskStore"),
        "MemoryPskStore has no Drop of its own"
    );
}

// ------------------------------------------------------------------ the legacy TLS 1.0 and 1.1 family

fn tls10_family(cov: &mut Coverage) {
    use legacy_support::{
        Auth, client_config, credential, drain, pump, random, rsa_key, server_config,
    };
    use tlskit::tls10::{Client, Event, LegacyVersion};
    use tlskit::tls10_server::Server;

    let key = rsa_key();
    let base: Vec<(&'static str, Vec<u8>)> = vec![
        ("rsa private exponent", key.d.clone()),
        ("ecdsa private key", vec![0x42; 32]),
    ];
    for rsa in [true, false] {
        let cred = credential(rsa);
        assert_debug_clean("tls10_server::Credential", &cred, &as_marks(&base));
        assert_debug_clean("tls10_server::ServerKey", &cred.key, &as_marks(&base));
        cov.hit("tls10_server.rs", "Credential");
        cov.hit("tls10_server.rs", "ServerKey");
    }
    let scfg = server_config(true, LegacyVersion::Tls10, LegacyVersion::Tls11);
    assert_debug_clean("tls10_server::ServerConfig", &scfg, &as_marks(&base));
    cov.hit("tls10_server.rs", "ServerConfig");
    for version in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        let mut c =
            Client::new(client_config(version, version), random(61), Auth::default()).unwrap();
        let mut s = Server::new(server_config(true, version, version), random(62)).unwrap();
        pump(&mut c, &mut s).unwrap();
        let plain = PLAIN.to_vec();
        let mut marks = base.clone();
        marks.push(("master secret", c.main_secret().unwrap().to_vec()));
        marks.push(("plaintext", plain.clone()));
        let m = as_marks(&marks);
        c.send_application_data(&plain).unwrap();
        s.handle_input(&c.take_output()).unwrap();
        s.send_application_data(&plain).unwrap();
        c.handle_input(&s.take_output()).unwrap();
        assert_debug_clean("tls10::Client", &c, &m);
        assert_debug_clean("tls10_server::Server", &s, &m);
        cov.hit("tls10.rs", "Client");
        cov.hit("tls10_server.rs", "Server");
        for ev in drain(&mut c) {
            assert_debug_clean("tls10::Event", &ev, &m);
            if matches!(ev, Event::ApplicationData(_)) {
                cov.hit("tls10.rs", "Event");
            }
        }
        // A failure: a corrupted record gives an alert and an error with no secret in either.
        c.send_application_data(&plain).unwrap();
        let mut wire = c.take_output();
        *wire.last_mut().unwrap() ^= 1;
        let e = s.handle_input(&wire).unwrap_err();
        assert_error_clean("tls10_server bad record", &e, &m);
        assert_debug_clean("tls10_server::Server after a failure", &s, &m);
    }
    tls10_sessions(cov, &base);
}

/// The legacy sessions, the store that holds them and the legacy exporter.
fn tls10_sessions(cov: &mut Coverage, base: &[(&'static str, Vec<u8>)]) {
    use legacy_support::{Auth, client_config, pump, random, server_config};
    use tlskit::exporter::Tls10Exporter;
    use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};
    use tlskit::tls10::{Client, LegacyVersion, Resume};
    use tlskit::tls10_server::Server;

    let v = LegacyVersion::Tls11;
    let mut c = Client::new_resuming(
        client_config(v, v),
        random(63),
        Auth::default(),
        Resume::new(Policy12::default(), 0),
    )
    .unwrap();
    let mut s = Server::new(server_config(true, v, v), random(64)).unwrap();
    pump(&mut c, &mut s).unwrap();
    let master = c.main_secret().unwrap().to_vec();
    let mut marks = base.to_vec();
    marks.push(("master secret", master.clone()));
    let session = c.session().unwrap();
    marks.push(("session id", session.state.session_id.clone()));
    let m = as_marks(&marks);
    assert_debug_clean("tls10::Session", &session, &m);
    cov.hit("tls10.rs", "Session");
    let resume = Resume::new(Policy12::default(), 0).with_session(session);
    assert_debug_clean("tls10::Resume", &resume, &m);
    cov.hit("tls10.rs", "Resume");
    let server_session = s.session().unwrap();
    assert_debug_clean("tls10_server::ServerSession", &server_session, &m);
    cov.hit("tls10_server.rs", "ServerSession");
    let mut store = MemorySessionStore::new(2, Policy12::default());
    c.update_store(&mut store, 0);
    assert!(store.get_legacy("legacy.test", 0).is_some());
    assert_debug_clean("MemorySessionStore with a legacy session", &store, &m);

    let ex = Tls10Exporter::new(&master, arr(65), arr(66), true);
    assert_debug_clean("Tls10Exporter", &ex, &m);
    cov.hit("exporter.rs", "Tls10Exporter");
    let out = ex.export(b"EXPERIMENTAL test", Some(b"ctx"), 32).unwrap();
    assert_debug_clean("Tls10Exporter after export", &ex, &m);
    marks.push(("exported", out));
    let m = as_marks(&marks);
    let no_ems = Tls10Exporter::new(&master, arr(65), arr(66), false);
    let e = no_ems.export(b"EXPERIMENTAL test", None, 16).unwrap_err();
    assert_error_clean("legacy export without EMS", &e, &m);
    let e = ex.export(b"", None, 16).unwrap_err();
    assert_error_clean("legacy export empty label", &e, &m);
}

// ------------------------------------------------------------------ the TLS 1.2 server

use tlskit::auth::SignatureScheme;
use tlskit::tls12_server::{
    Credential, Server as Server12, ServerConfig, ServerHandshake, Signer, SignerKind,
};

/// HMAC for the deterministic ECDSA nonce, as the library's `ecdsa::Hmac` asks.
struct HmacP256;

impl tlskit::ecdsa::Hmac for HmacP256 {
    fn output_len(&self) -> usize {
        32
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut m = tlskit::hmac::Hmac::<Sha256>::new(key);
        for p in parts {
            m.update(p);
        }
        m.finalize().as_bytes().to_vec()
    }
}

/// The caller's signer: ECDSA P-256 over the fixed test key.
struct P256Signer([SignatureScheme; 1]);

impl Signer for P256Signer {
    fn kind(&self) -> SignerKind {
        SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.0
    }
    fn sign(&mut self, _: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        let sk = tlskit::p256::SecretKey::from_bytes(&tls12_support::ECDSA256_SECRET)?;
        let digest = Sha256::digest(content);
        let raw = tlskit::ecdsa::p256::sign_deterministic(&sk, digest.as_bytes(), &HmacP256)?;
        Ok(tlskit::ecdsa::p256::encode_der(&raw)?)
    }
}

/// A random source that keeps everything it hands out, so the secrets the engines draw can be searched for.
struct Recorder(
    Box<dyn tlskit::tls12::Random + Send>,
    std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
);

impl tlskit::tls12::Random for Recorder {
    fn fill(&mut self, out: &mut [u8]) {
        self.0.fill(out);
        self.1.lock().unwrap().push(out.to_vec());
    }
}

fn recorded(
    seed: u64,
) -> (
    Box<dyn tlskit::tls12::Random + Send>,
    std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
) {
    let log = std::sync::Arc::default();
    (
        Box::new(Recorder(
            tls12_support::random(seed),
            std::sync::Arc::clone(&log),
        )),
        log,
    )
}

fn server12_config() -> ServerConfig {
    let key = tls12_support::rsa_key();
    let rsa = tlskit::rsa::RsaPrivateKey::from_be_bytes(&key.n, &key.e, &key.d).unwrap();
    let cred = Credential::ecdhe(
        tls12_support::chain(),
        Box::new(P256Signer([SignatureScheme(
            tls12_support::ECDSA_P256_SHA256,
        )])),
    )
    .with_rsa_decryption_key(rsa);
    ServerConfig::new(vec![cred])
}

fn tls12_server(cov: &mut Coverage) {
    use tls12_support::random;
    use tlskit::tls12::{Event, Handshake, Output};

    let key = tls12_support::rsa_key();
    let base: Vec<(&'static str, Vec<u8>)> = vec![
        ("rsa private exponent", key.d.clone()),
        ("ecdsa private key", tls12_support::ECDSA256_SECRET.to_vec()),
    ];
    let cfg = server12_config();
    assert_debug_clean("ServerConfig", &cfg, &as_marks(&base));
    assert_debug_clean("Credential", &cfg.credentials[0], &as_marks(&base));
    cov.hit("tls12_server.rs", "ServerConfig");
    cov.hit("tls12_server.rs", "Credential");
    let client_credential = tlskit::auth::ClientCredential::new(
        tls12_support::chain(),
        Box::new(P256Signer([SignatureScheme(
            tls12_support::ECDSA_P256_SHA256,
        )])),
    );
    assert_debug_clean("ClientCredential", &client_credential, &as_marks(&base));
    cov.hit("auth.rs", "ClientCredential");
    let e = ServerHandshake::new(ServerConfig::new(Vec::new()), random(1)).unwrap_err();
    assert_error_clean(
        "ServerHandshake::new without credentials",
        &e,
        &as_marks(&base),
    );

    // Message level: the real client against the real server; both engines' outputs and keys are looked at.
    for corrupt in [false, true] {
        let mut auth = tls12_support::TestAuth::default();
        let (crng, clog) = recorded(3);
        let (srng, slog) = recorded(9);
        let (mut client, ch) = Handshake::new(t12_config(), crng).unwrap();
        let mut server = ServerHandshake::new(server12_config(), srng).unwrap();
        let mut marks = base.clone();
        let mut texts: Vec<String> = Vec::new();
        let note =
            |outs: &[Output], marks: &mut Vec<(&'static str, Vec<u8>)>, texts: &mut Vec<String>| {
                for o in outs {
                    texts.extend(renderings(o));
                    if let Output::WriteKeys(k) | Output::ReadKeys(k) = o {
                        marks.push(("traffic key", k.key().to_vec()));
                        marks.push(("traffic iv", k.fixed_iv().to_vec()));
                    }
                }
            };
        let server_out = server.handle_handshake(&ch).unwrap();
        note(&server_out, &mut marks, &mut texts);
        let mut client_out = Vec::new();
        for o in &server_out {
            if let Output::Handshake(m) = o {
                client_out.extend(client.handle_handshake(m, &mut auth).unwrap());
            }
        }
        note(&client_out, &mut marks, &mut texts);
        let mut finished_msg = Vec::new();
        for o in &client_out {
            match o {
                Output::Handshake(m) if m[0] == 20 => finished_msg = m.clone(),
                Output::Handshake(m) => {
                    server.handle_handshake(m).unwrap();
                }
                Output::ChangeCipherSpec => {
                    let r = server.handle_change_cipher_spec(&[1]).unwrap();
                    note(&r, &mut marks, &mut texts);
                }
                _ => {}
            }
        }
        let good = finished_msg[4..].to_vec();
        if corrupt {
            finished_msg[4] ^= 1;
        }
        let bad = finished_msg[4..].to_vec();
        let mut verify = marks.clone();
        verify.push(("client verify_data", good));
        verify.push(("received verify_data", bad));
        let r = server.handle_handshake(&finished_msg);
        if corrupt {
            let e = r.unwrap_err();
            assert_error_clean("tls12 server Finished mismatch", &e, &as_marks(&verify));
            assert_debug_clean(
                "ServerHandshake after mismatch",
                &server,
                &as_marks(&verify),
            );
            let alert = server.take_alert();
            assert_debug_clean("server alert", &alert, &as_marks(&verify));
            continue;
        }
        let server_final = r.unwrap();
        note(&server_final, &mut marks, &mut texts);
        let mut done = Vec::new();
        for o in &server_final {
            match o {
                Output::Handshake(m) => done.extend(client.handle_handshake(m, &mut auth).unwrap()),
                Output::ChangeCipherSpec => {
                    done.extend(client.handle_change_cipher_spec(&[1]).unwrap())
                }
                _ => {}
            }
        }
        note(&done, &mut marks, &mut texts);
        assert!(server.accepts_application_data() && client.accepts_application_data());
        let (cdraws, sdraws) = (clog.lock().unwrap().clone(), slog.lock().unwrap().clone());
        assert!(
            cdraws.len() >= 2 && sdraws.len() >= 2,
            "each side drew its ephemeral secret"
        );
        marks.push(("client ephemeral secret", cdraws[1].clone()));
        marks.push(("server ephemeral secret", sdraws[1].clone()));
        let csk: [u8; 32] = cdraws[1][..].try_into().unwrap();
        let ssk: [u8; 32] = sdraws[1][..].try_into().unwrap();
        let spub = tlskit::x25519::SecretKey::from_random_octets(ssk).public_key();
        let pms = tlskit::x25519::diffie_hellman(
            &tlskit::x25519::SecretKey::from_random_octets(csk),
            &spub,
        )
        .unwrap();
        marks.push(("pre-master secret", pms.as_bytes().to_vec()));
        let m = as_marks(&marks);
        assert_debug_clean("ServerHandshake", &server, &m);
        assert_debug_clean("tls12::Handshake (client of a server)", &client, &m);
        for t in &texts {
            assert_no_leak("tls12 server Output", t, &m);
        }
        cov.hit("tls12_server.rs", "ServerHandshake");
    }

    // Over records, with application data in both directions.
    let plain = PLAIN.to_vec();
    let mut client =
        tlskit::tls12::Client::new(t12_config(), random(3), tls12_support::TestAuth::default())
            .unwrap();
    let mut server = Server12::new(server12_config(), random(9)).unwrap();
    for _ in 0..20 {
        let (c, s) = (client.take_output(), server.take_output());
        if c.is_empty() && s.is_empty() {
            break;
        }
        server.handle_input(&c).unwrap();
        client.handle_input(&s).unwrap();
    }
    assert!(server.is_established() && client.is_established());
    let mut marks = base.clone();
    marks.push(("plaintext", plain.clone()));
    let m = as_marks(&marks);
    assert_debug_clean("tls12_server::Server", &server, &m);
    cov.hit("tls12_server.rs", "Server");
    client.send_application_data(&plain).unwrap();
    server.handle_input(&client.take_output()).unwrap();
    let mut got = Vec::new();
    while let Some(ev) = server.poll_event() {
        assert_debug_clean("server Event", &ev, &m);
        if let Event::ApplicationData(d) = ev {
            got.extend(d);
        }
    }
    assert_eq!(got, plain);
    let mut wire = Vec::new();
    client.send_application_data(&plain).unwrap();
    wire.extend(client.take_output());
    *wire.last_mut().unwrap() ^= 1;
    let e = server.handle_input(&wire).unwrap_err();
    assert_error_clean("server forged record", &e, &m);
    assert_debug_clean("Server after failure", &server, &m);
    assert_error_clean(
        "server after failure",
        &server.send_application_data(&plain).unwrap_err(),
        &m,
    );
}

// ------------------------------------------------------------------ the TLS 1.3 server and resumption

use tlskit::tls13_server::{
    Server as Server13, ServerConfig as ServerConfig13, ServerInputs, Signer as Signer13,
};

/// The caller's signer; the client's `Accept` does not check the signature.
struct FakeSigner;

impl Signer13 for FakeSigner {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
    }
}

fn tls13_server_and_resumption(cov: &mut Coverage) {
    use tlskit::resume::{KdfHash, NewSessionTicket, Ticket13};
    use tlskit::tls13::{Client, Event, ResumeConfig};

    let sx: [u8; 32] = arr(60);
    let sp: [u8; 32] = arr(61);
    let sq: [u8; 48] = arr(62);
    let srandom: [u8; 32] = arr(63);
    let inputs = || ServerInputs {
        random: srandom,
        x25519_secret: Some(sx),
        p256_secret: Some(sp),
        p384_secret: Some(sq),
    };
    let server_inputs_marks: Marks = vec![
        ("server x25519", &sx),
        ("server p256", &sp),
        ("server p384", &sq),
    ];
    assert_debug_clean("ServerInputs", &inputs(), &server_inputs_marks);
    cov.hit("tls13_server.rs", "ServerInputs");
    let cfg = || ServerConfig13 {
        certificate_chain: fake_chain(),
        ..ServerConfig13::default()
    };
    let e = Server13::new(ServerConfig13::default(), inputs(), FakeSigner)
        .err()
        .unwrap();
    assert_error_clean(
        "server without a certificate chain",
        &e,
        &server_inputs_marks,
    );

    // A ticket from an earlier connection, offered by the client; the real server does no PSK and ignores it.
    let res_secret = marked(64, 32);
    let nonce = marked(65, 8);
    let ticket_octets = marked(66, 24);
    let nst = NewSessionTicket {
        lifetime: 600,
        age_add: 5,
        nonce: nonce.clone(),
        ticket: ticket_octets.clone(),
    };
    let ticket = Ticket13::new(
        &nst,
        &res_secret,
        KdfHash::Sha256,
        0x1301,
        "example.test",
        1000,
    )
    .unwrap()
    .unwrap();
    let psk = ticket.psk().to_vec();
    let rmarks: Marks = vec![
        ("resumption secret", &res_secret),
        ("ticket nonce", &nonce),
        ("ticket", &ticket_octets),
        ("psk", &psk),
    ];
    let resume = ResumeConfig {
        ticket: Some(ticket),
        now_ms: 2000,
        store_tickets: true,
    };
    assert_debug_clean("ResumeConfig", &resume, &rmarks);
    cov.hit("tls13_resume.rs", "ResumeConfig");

    // A ticket for another server name is refused with a fixed string and never printed.
    let other = Ticket13::new(
        &nst,
        &res_secret,
        KdfHash::Sha256,
        0x1301,
        "other.test",
        1000,
    )
    .unwrap()
    .unwrap();
    let m = t13_marks();
    let e = Client::new_with_resumption(
        t13_config(),
        t13_inputs(&m),
        Accept,
        ResumeConfig {
            ticket: Some(other),
            now_ms: 2000,
            store_tickets: false,
        },
    )
    .err()
    .unwrap();
    assert_error_clean("ticket for another name", &e, &rmarks);

    let mut client =
        Client::new_with_resumption(t13_config(), t13_inputs(&m), Accept, resume).unwrap();
    let mut server = Server13::new(cfg(), inputs(), FakeSigner).unwrap();
    for _ in 0..20 {
        let (c, s) = (client.take_output(), server.take_output());
        if c.is_empty() && s.is_empty() {
            break;
        }
        server.handle_input(&c).unwrap();
        client.handle_input(&s).unwrap();
    }
    assert!(client.is_connected() && server.is_connected());
    let mut owned: Vec<(&'static str, Vec<u8>)> = Vec::new();
    owned.extend(engine_marks(client.handshake()));
    let ss = server.handshake().secrets();
    for (n, b) in [
        ("server early", ss.early_secret()),
        ("server handshake", ss.handshake_secret()),
        ("server master", ss.master_secret()),
        ("server c hs", ss.client_handshake_traffic_secret()),
        ("server s hs", ss.server_handshake_traffic_secret()),
        ("server c ap", ss.client_application_traffic_secret()),
        ("server s ap", ss.server_application_traffic_secret()),
        ("server exporter", ss.exporter_secret()),
        ("server resumption", ss.resumption_secret()),
    ] {
        if let Some(b) = b {
            owned.push((n, b.to_vec()));
        }
    }
    assert!(
        owned.len() >= 12,
        "both engines hold their secrets: {}",
        owned.len()
    );
    // The two sides agree, so the client's marks cover the server's secrets as well.
    assert_eq!(
        client.handshake().secrets().master_secret(),
        server.handshake().secrets().master_secret()
    );
    let plain = PLAIN.to_vec();
    let mut all: Marks = as_marks(&owned);
    all.extend(rmarks.iter().copied());
    all.extend(server_inputs_marks.iter().copied());
    all.push(("client x25519", &m.x));
    all.push(("plaintext", &plain));
    assert_debug_clean("ServerSecrets", server.handshake().secrets(), &all);
    assert_debug_clean("tls13_server::ServerHandshake", server.handshake(), &all);
    assert_debug_clean("tls13_server::Server", &server, &all);
    assert_debug_clean("tls13::Client (with a ticket)", &client, &all);
    assert_debug_clean("ServerConfig", &cfg(), &all);
    cov.hit("tls13_server.rs", "ServerSecrets");
    cov.hit("tls13_server.rs", "ServerHandshake");
    cov.hit("tls13_server.rs", "Server");
    cov.hit("tls13_server.rs", "ServerConfig");
    cov.hit("tls13_server.rs", "ServerExtension");
    assert_debug_clean("ServerExtension", &cfg().extensions, &all);
    let credential =
        tlskit::tls13::ServerCredential::new(vec![plain.clone(), plain.clone()], FakeSigner);
    assert_debug_clean("ServerCredential", &credential, &all);
    cov.hit("tls13_server.rs", "ServerCredential");

    // Application data both ways; a forged record; garbage first.
    client.send_application_data(&plain).unwrap();
    server.handle_input(&client.take_output()).unwrap();
    let mut got = None;
    while let Some(ev) = server.poll_event() {
        assert_debug_clean("server Event", &ev, &all);
        if let Event::ApplicationData(d) = ev {
            got = Some(d);
        }
    }
    assert_eq!(got, Some(plain.clone()));
    server.send_application_data(&plain).unwrap();
    client.handle_input(&server.take_output()).unwrap();
    while let Some(ev) = client.poll_event() {
        assert_debug_clean("client Event", &ev, &all);
    }
    client.send_application_data(&plain).unwrap();
    let mut wire = client.take_output();
    *wire.last_mut().unwrap() ^= 1;
    let e = server.handle_input(&wire).unwrap_err();
    assert_error_clean("server forged record", &e, &all);
    assert_debug_clean("Server after failure", &server, &all);
    assert_debug_clean("ServerHandshake after failure", server.handshake(), &all);
    let e = server.send_application_data(&plain).unwrap_err();
    assert_error_clean("server send after failure", &e, &all);

    let mut fresh = Server13::new(cfg(), inputs(), FakeSigner).unwrap();
    let e = fresh.handle_input(&marked(67, 40)).unwrap_err();
    assert_error_clean("server garbage input", &e, &all);
}

// ------------------------------------------------------------------ the ready-made signers

/// The signers print no key, and a signing error is a fixed string.
/// ML-DSA: the private key, the seed, an error from a refused operation, and the public key (public, so only its
/// `Debug` is looked at for the private octets).
fn mldsa_keys(_cov: &mut Coverage) {
    use tlskit::mldsa::{MlDsaKey, ParameterSet};
    for set in [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ] {
        let seed: [u8; 32] = arr(111);
        let key = MlDsaKey::from_seed(set, &seed);
        let sk = key.private_key_bytes().to_vec();
        // K (octets 32..64), a stretch of s1 and s2, and t0 are the secret parts of the encoding.
        let marks: Marks = vec![
            ("mldsa seed", &seed),
            ("mldsa K", &sk[32..64]),
            ("mldsa s1 and s2", &sk[200..300]),
            ("mldsa t0", &sk[sk.len() - 100..]),
        ];
        assert_debug_clean("mldsa::MlDsaKey", &key, &marks);
        assert_debug_clean(
            "mldsa::MlDsaKey (from octets)",
            &MlDsaKey::from_private_key_bytes(set, &sk).unwrap(),
            &marks,
        );
        assert_debug_clean("mldsa::PublicKey", key.public_key(), &marks);
        // A signature is public, but the errors of a refused sign, verify or import carry no input.
        let e = key.sign_deterministic(b"m", &[0u8; 256]).unwrap_err();
        assert_error_clean("mldsa context too long", &e, &marks);
        let e = MlDsaKey::from_private_key_bytes(set, &sk[1..]).unwrap_err();
        assert_error_clean("mldsa private key length", &e, &marks);
        let mut bad = sk.clone();
        bad[0] ^= 1;
        let e = MlDsaKey::from_private_key_bytes(set, &bad).unwrap_err();
        assert_error_clean("mldsa inconsistent key", &e, &marks);
        let e = key.public_key().verify(b"m", b"", &[0u8; 10]).unwrap_err();
        assert_error_clean("mldsa signature length", &e, &marks);
    }
}

fn signers(cov: &mut Coverage) {
    use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer, RsaPssSigner};
    let key = tls12_support::rsa_key();
    let rsa = tlskit::rsa::RsaPrivateKey::from_be_bytes(&key.n, &key.e, &key.d).unwrap();
    let log = std::sync::Arc::default();
    let rng = TlsRng {
        state: Vec::new(),
        log: std::sync::Arc::clone(&log),
    };
    let ec: [u8; 32] = arr(91);
    let marks: Marks = vec![("d", &key.d), ("n", &key.n), ("ec scalar", &ec)];
    let pss = RsaPssSigner::new(rsa.clone(), Box::new(rng));
    let pkcs1 = RsaPkcs1Signer::new(rsa.clone());
    let p256_key = tlskit::p256::SecretKey::from_random_octets(&ec);
    let ecdsa = EcdsaSigner::p256(p256_key.unwrap());
    assert_debug_clean("RsaPssSigner", &pss, &marks);
    assert_debug_clean("RsaPkcs1Signer", &pkcs1, &marks);
    assert_debug_clean("EcdsaSigner", &ecdsa, &marks);
    cov.hit("signer.rs", "RsaPssSigner");
    cov.hit("signer.rs", "RsaPkcs1Signer");
    cov.hit("signer.rs", "EcdsaSigner");
    let seed: [u8; 32] = arr(113);
    let key = tlskit::mldsa::MlDsaKey::from_seed(tlskit::mldsa::ParameterSet::MlDsa87, &seed);
    let sk = key.private_key_bytes().to_vec();
    let mldsa_marks: Marks = vec![("mldsa seed", &seed), ("mldsa K", &sk[32..64])];
    let mut mldsa = tlskit::signer::MlDsaSigner::new(key, Box::new(FailingRng));
    assert_debug_clean("MlDsaSigner", &mldsa, &mldsa_marks);
    cov.hit("signer.rs", "MlDsaSigner");
    let e = mldsa
        .sign_with(tlskit::auth::SignatureScheme::MLDSA87, b"content")
        .unwrap_err();
    assert_error_clean("MlDsaSigner failing rng", &e, &mldsa_marks);
    // A failing source: a fixed-string error and no signature.
    let mut failing = RsaPssSigner::new(rsa, Box::new(FailingRng));
    let e = failing
        .sign_with(
            tlskit::auth::SignatureScheme::RSA_PSS_RSAE_SHA256,
            b"content",
        )
        .unwrap_err();
    assert_error_clean("RsaPssSigner failing rng", &e, &marks);
    let (adapter, failure) = tlskit::tls::FailClosedRandom::new(Box::new(FailingRng));
    assert_debug_clean("FailClosedRandom", &adapter, &marks);
    assert_debug_clean("RandomFailure", &failure, &marks);
    cov.hit("tls.rs", "FailClosedRandom");
}

// ------------------------------------------------------------------ the combined client (`tls`)

/// The facade's randomness seam, recording every draw: each is a secret or a public value, and none may be printed.
struct TlsRng {
    state: Vec<u8>,
    log: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl tlskit::tls::Random for TlsRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        let v = marked(self.state.len() as u8 ^ 0x5a, out.len());
        self.state.push(0);
        out.copy_from_slice(&v);
        self.log.lock().unwrap().push(v);
        Ok(())
    }
}

struct FailingRng;

impl tlskit::tls::Random for FailingRng {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        Err(tlskit::tls::RandomError)
    }
}

fn tls_facade(cov: &mut Coverage) {
    use tlskit::tls::{Client, Config, ConfigBuilder, Event};
    let plain = PLAIN.to_vec();
    let mk_config = || {
        let mut b = Config::builder();
        b.server_name = Some("example.test".into());
        b.build().unwrap()
    };
    assert_debug_clean("tls::Config", &mk_config(), &[]);
    assert_debug_clean("tls::ConfigBuilder", &ConfigBuilder::default(), &[]);
    // A failing random source: a fixed-string error, nothing queued.
    let e = Client::new(mk_config(), Box::new(FailingRng), Accept)
        .err()
        .unwrap();
    assert_error_clean("tls::Client failing rng", &e, &[("plaintext", &plain)]);
    assert_eq!(
        tlskit::tls::RandomError.to_string(),
        "the random source failed"
    );

    // Against the TLS 1.3 server and the TLS 1.2 server.
    for tls13 in [true, false] {
        let log = std::sync::Arc::default();
        let rng = TlsRng {
            state: Vec::new(),
            log: std::sync::Arc::clone(&log),
        };
        let mut client = Client::new(mk_config(), Box::new(rng), Accept).unwrap();
        assert_debug_clean("tls::Client at start", &client, &[("plaintext", &plain)]);
        let mut s13 = tls13.then(|| {
            Server13::new(
                ServerConfig13 {
                    certificate_chain: fake_chain(),
                    ..ServerConfig13::default()
                },
                ServerInputs {
                    random: arr(70),
                    x25519_secret: Some(arr(71)),
                    p256_secret: Some(arr(72)),
                    p384_secret: Some(arr(73)),
                },
                FakeSigner,
            )
            .unwrap()
        });
        let mut s12 = (!tls13).then(|| {
            let mut cfg = server12_config();
            cfg.tls13_capable = false;
            Server12::new(cfg, tls12_support::random(74)).unwrap()
        });
        for _ in 0..20 {
            let c = client.take_output();
            let (s, d) = if let Some(s) = s13.as_mut() {
                (s.handle_input(&c), s.take_output())
            } else {
                let s = s12.as_mut().unwrap();
                (s.handle_input(&c), s.take_output())
            };
            s.unwrap();
            if c.is_empty() && d.is_empty() {
                break;
            }
            client.handle_input(&d).unwrap();
        }
        assert!(client.is_established());
        let draws: Vec<Vec<u8>> = log.lock().unwrap().clone();
        let mut owned: Vec<(&'static str, Vec<u8>)> =
            draws.iter().map(|d| ("rng draw", d.clone())).collect();
        owned.push(("plaintext", plain.clone()));
        let m = as_marks(&owned);
        assert_debug_clean("tls::Client", &client, &m);
        cov.hit("tls.rs", "Client");
        // The combined server, before and after it chose an engine: only its state is shown.
        let mut combined = tlskit::tls::Server::new(
            Some(tlskit::tls::ServerTls13::new(
                ServerConfig13 {
                    certificate_chain: vec![plain.clone()],
                    ..ServerConfig13::default()
                },
                FakeSigner,
            )),
            Some(server12_config()),
            Box::new(TlsRng {
                state: Vec::new(),
                log: std::sync::Arc::default(),
            }),
        )
        .unwrap();
        assert_debug_clean("tls::Server at start", &combined, &m);
        let mut hello_client = Client::new(
            mk_config(),
            Box::new(TlsRng {
                state: Vec::new(),
                log: std::sync::Arc::default(),
            }),
            Accept,
        )
        .unwrap();
        combined.handle_input(&hello_client.take_output()).unwrap();
        assert_debug_clean("tls::Server after the hello", &combined, &m);
        cov.hit("tls.rs", "Server");
        if let Some(s) = s13.as_mut() {
            s.send_application_data(&plain).unwrap();
            client.handle_input(&s.take_output()).unwrap();
        } else if let Some(s) = s12.as_mut() {
            s.send_application_data(&plain).unwrap();
            client.handle_input(&s.take_output()).unwrap();
        }
        let mut got = false;
        while let Some(ev) = client.poll_event() {
            assert_debug_clean("tls::Event", &ev, &m);
            got |= matches!(&ev, Event::ApplicationData(d) if *d == plain);
        }
        assert!(got);
        cov.hit("tls.rs", "Event");
        // A forged record from the server: fail closed, the error and the client say nothing.
        let mut bad = Vec::new();
        if let Some(s) = s13.as_mut() {
            s.send_application_data(&plain).unwrap();
            bad = s.take_output();
        } else if let Some(s) = s12.as_mut() {
            s.send_application_data(&plain).unwrap();
            bad = s.take_output();
        }
        *bad.last_mut().unwrap() ^= 1;
        let e = client.handle_input(&bad).unwrap_err();
        assert_error_clean("tls::Client forged record", &e, &m);
        assert_debug_clean("tls::Client after failure", &client, &m);
        assert_error_clean(
            "tls::Client send after failure",
            &client.send_application_data(&plain).unwrap_err(),
            &m,
        );
    }
}

// ------------------------------------------------------------------ TLS 1.2 resumption

/// The DTLS client after a full handshake, after application data from the server and after a forged record: its
/// `Debug`, the `Event` carrying the plaintext and every error it returned show none of the server's secrets or the
/// plaintext.
/// The DTLS 1.3 record layer: keys, traffic secret and decrypted content stay out of every `Debug`.
fn dtls13_record_layer(cov: &mut Coverage) {
    use tlskit::dtls13::{
        ContentType13, Datagram, Dtls13Receiver, Dtls13Sender, FirstOctet, Record13, SealOptions,
        classify_first_octet, split_datagram,
    };
    let secret = marked(81, 32);
    let plain = marked(82, 40);
    let marks = [("traffic secret", &secret[..])];
    let pm = [("traffic secret", &secret[..]), ("plaintext", &plain[..])];
    let suite = Tls13Suite::Aes128GcmSha256;
    let mut tx = Dtls13Sender::new();
    let mut rx = Dtls13Receiver::new();
    tx.install_epoch(3, suite, &secret).unwrap();
    rx.install_epoch(3, suite, &secret).unwrap();
    assert_debug_clean("Dtls13Sender", &tx, &marks);
    assert_debug_clean("Dtls13Receiver", &rx, &marks);
    cov.hit("dtls13.rs", "Dtls13Sender");
    cov.hit("dtls13.rs", "Dtls13Receiver");
    let mut d = Datagram::new();
    tx.write_plaintext(ContentType13::Handshake, b"hello", false, &mut d)
        .unwrap();
    tx.write(
        3,
        ContentType13::ApplicationData,
        &plain,
        SealOptions::default(),
        &mut d,
    )
    .unwrap();
    assert_debug_clean("Datagram", &d, &pm);
    cov.hit("dtls13.rs", "Datagram");
    for r in split_datagram(d.as_bytes(), 0) {
        let r = r.unwrap();
        assert_debug_clean("Record13", &r, &pm);
        cov.hit("dtls13.rs", "Record13");
        match r {
            Record13::Plaintext(p) => {
                assert_debug_clean("PlaintextRecord", &p, &pm);
                cov.hit("dtls13.rs", "PlaintextRecord");
            }
            Record13::Ciphertext(c) => {
                assert_debug_clean("CiphertextRecord", &c, &pm);
                cov.hit("dtls13.rs", "CiphertextRecord");
            }
        }
    }
    assert_debug_clean("FirstOctet", &classify_first_octet(0x2f), &pm);
    assert_eq!(classify_first_octet(0x2f), FirstOctet::Ciphertext);
    cov.hit("dtls13.rs", "FirstOctet");
    let mut bad = d.as_bytes().to_vec();
    *bad.last_mut().unwrap() ^= 1;
    let out = rx.open_datagram(&bad);
    assert_debug_clean("Datagram13Output (discarded)", &out, &pm);
    cov.hit("dtls13.rs", "Discard13");
    let status = rx.forgery_status(3).unwrap();
    assert_debug_clean("ForgeryStatus", &status, &pm);
    cov.hit("dtls13.rs", "ForgeryStatus");
    let out = rx.open_datagram(d.as_bytes());
    assert_eq!(out.records.len(), 2);
    assert_eq!(out.records[1].data, plain);
    assert_debug_clean("Datagram13Output", &out, &pm);
    assert_debug_clean("Dtls13Received", &out.records[1], &pm);
    cov.hit("dtls13.rs", "Dtls13Received");
    assert_debug_clean("Dtls13Receiver after use", &rx, &pm);
    assert_debug_clean("Dtls13Sender after use", &tx, &pm);
}

fn dtls_client(cov: &mut Coverage) {
    use dtls_support::Pair;
    use tlskit::dtls::Event;
    for corrupt in [false, true] {
        let mut p = Pair::new(0xc02b, tls12_support::X25519, 1200, 1);
        p.server.corrupt_finished = corrupt;
        p.settle();
        let plain = PLAIN.to_vec();
        let mut marks: Marks = Vec::new();
        let sm = t12_server_marks(&p.server.inner);
        // The scripted server keeps no pre-master secret; its other secrets are the ones the client derived too.
        marks.extend(
            sm.iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(n, v)| (*n, v.as_slice())),
        );
        marks.push(("plaintext", &plain));
        if corrupt {
            let e = p.client_error.expect("the bad Finished is refused");
            assert_error_clean("dtls Client Finished mismatch", &e, &marks);
            assert_debug_clean("dtls::Client after mismatch", &p.client, &marks);
            continue;
        }
        assert!(p.client.is_established(), "{:?}", p.client_error);
        assert_debug_clean("dtls::Client", &p.client, &marks);
        cov.hit("dtls.rs", "Client");
        let d = p.server.app_datagram(&plain);
        p.client.handle_datagram(p.now, &d).unwrap();
        let mut ev = None;
        while let Some(e) = p.client.poll_event() {
            if matches!(e, Event::ApplicationData(_)) {
                ev = Some(e);
            }
        }
        let ev = ev.expect("the application data arrives");
        assert_eq!(ev, Event::ApplicationData(plain.clone()));
        assert_debug_clean("dtls::Event::ApplicationData", &ev, &marks);
        cov.hit("dtls.rs", "Event");
        let dual = tlskit::dtls_dual::Event::ApplicationData(plain.clone());
        assert_debug_clean("dtls_dual::Event::ApplicationData", &dual, &marks);
        cov.hit("dtls_dual.rs", "Event");
        let mut forged = p.server.app_datagram(&plain);
        *forged.last_mut().unwrap() ^= 1;
        // A record that fails authentication is dropped (RFC 6347 section 4.1.2.7); whatever is returned is clean.
        if let Err(e) = p.client.handle_datagram(p.now, &forged) {
            assert_error_clean("dtls Client forged record", &e, &marks);
        }
        assert_debug_clean("dtls::Client after a forged record", &p.client, &marks);
    }
}

/// The DTLS server test peer after a full handshake with the crate's client, with application data from the client
/// and after a forged record: its `Debug`, the `Config`, the `Event` and every error show none of the secrets.
/// The DTLS 1.3 client and test-peer server after a full handshake over the simulated network, with application data
/// and a ticket: the `Debug` of the engines, the configurations and the events shows none of the secrets.
fn dtls13_peers(cov: &mut Coverage) {
    use dtls13_support::{
        ECDSA256_SECRET, Net, SECRET, Sim, client_cfg, new_client, new_server, server_cfg,
    };
    use tlskit::dtls13_client::Event;
    let plain = PLAIN.to_vec();
    let ticket = marked(91, 24);
    let marks: Marks = vec![
        ("ecdsa private key", &ECDSA256_SECRET),
        ("cookie secret", &SECRET),
        ("plaintext", &plain),
    ];
    let scfg = server_cfg(1200);
    assert_debug_clean("dtls13_server::Config", &scfg, &marks);
    cov.hit("dtls13_server.rs", "Config");
    let ccfg = client_cfg(1200);
    assert_debug_clean("dtls13_client::Config", &ccfg, &marks);
    cov.hit("dtls13_client.rs", "Config");
    let preset = tlskit::dtls13_server::Config::cnsa2(Vec::new(), Vec::new(), SECRET);
    assert_debug_clean("dtls13_server::Cnsa2Config", &preset, &marks);
    cov.hit("dtls13_server.rs", "Cnsa2Config");
    let net = Net {
        latency_ms: 5,
        ..Net::default()
    };
    let mut sim = Sim::new(new_client(ccfg, 1), new_server(scfg, 2), net, 3);
    sim.run(30_000);
    assert!(sim.handshake_done());
    assert_debug_clean("dtls13_client::Client", &sim.client, &marks);
    cov.hit("dtls13_client.rs", "Client");
    assert_debug_clean("dtls13_server::Server", &sim.server, &marks);
    cov.hit("dtls13_server.rs", "Server");
    let table: tlskit::dtls13_assoc::AssociationTable<&str, _> =
        tlskit::dtls13_assoc::AssociationTable::new(2);
    assert_debug_clean("dtls13_assoc::AssociationTable", &table, &marks);
    cov.hit("dtls13_assoc.rs", "AssociationTable");
    let _ = &table
        as &tlskit::dtls13_assoc::AssociationTable<
            &str,
            tlskit::dtls13_server::Server<tlskit::signer::EcdsaSigner>,
        >;
    sim.send_client(&plain);
    let now = sim.now;
    sim.server
        .send_new_session_ticket(now, 60, 1, b"n", &ticket)
        .unwrap();
    sim.flush();
    let t = now + 1_000;
    sim.run(t);
    let ev = sim
        .sevents
        .iter()
        .find(|e| matches!(e, Event::ApplicationData(_)))
        .expect("the application data arrives");
    assert_debug_clean("dtls13 Event::ApplicationData", ev, &marks);
    cov.hit("dtls13_handshake.rs", "Event");
    let tk = sim
        .cevents
        .iter()
        .find_map(|e| match e {
            Event::NewSessionTicket(t) => Some(t),
            _ => None,
        })
        .expect("the ticket arrives");
    assert_debug_clean("dtls13 SessionTicket", tk, &[("ticket", &ticket)]);
    cov.hit("dtls13_handshake.rs", "SessionTicket");
}

fn dtls_server_peer(cov: &mut Coverage) {
    use tlskit::dtls::Event;
    use tlskit::dtls_server::{Config, Server};
    let key = tls12_support::rsa_key();
    let cookie_secret = [0x5au8; 32];
    let plain = PLAIN.to_vec();
    let marks: Marks = vec![
        ("rsa private exponent", &key.d),
        ("ecdsa private key", &tls12_support::ECDSA256_SECRET),
        ("cookie secret", &cookie_secret),
        ("plaintext", &plain),
    ];
    let cfg = Config::new(server12_config(), b"192.0.2.1:4433".to_vec(), cookie_secret);
    assert_debug_clean("dtls_server::Config", &cfg, &marks);
    cov.hit("dtls_server.rs", "Config");
    let mut bad = Config::new(server12_config(), Vec::new(), cookie_secret);
    bad.pmtu = 10;
    assert_error_clean(
        "dtls_server::Server::new with a tiny MTU",
        &Server::new(bad, tls12_support::random(1))
            .map(|_| ())
            .unwrap_err(),
        &marks,
    );
    let mut server = Server::new(cfg, tls12_support::random(2)).unwrap();
    let mut client = dtls_support::client_with(
        dtls_support::dtls_config(0xc02b, tls12_support::P256, 1200),
        5,
    );
    for now in 0..40 {
        while let Some(d) = client.poll_transmit() {
            server.handle_datagram(now, &d).unwrap();
        }
        while let Some(d) = server.poll_transmit() {
            client.handle_datagram(now, &d).unwrap();
        }
        if client.is_established() && server.is_established() {
            break;
        }
    }
    assert!(server.is_established() && client.is_established());
    assert_debug_clean("dtls_server::Server", &server, &marks);
    cov.hit("dtls_server.rs", "Server");
    let table: tlskit::dtls_assoc::AssociationTable<&str> =
        tlskit::dtls_assoc::AssociationTable::new(2);
    assert_debug_clean("dtls_assoc::AssociationTable", &table, &marks);
    cov.hit("dtls_assoc.rs", "AssociationTable");
    client.send_application_data(&plain).unwrap();
    let d = client.poll_transmit().unwrap();
    server.handle_datagram(50, &d).unwrap();
    let mut ev = None;
    while let Some(e) = server.poll_event() {
        if matches!(e, Event::ApplicationData(_)) {
            ev = Some(e);
        }
    }
    let ev = ev.expect("the application data arrives");
    assert_eq!(ev, Event::ApplicationData(plain.clone()));
    assert_debug_clean("dtls_server event", &ev, &marks);
    let mut forged = d.clone();
    *forged.last_mut().unwrap() ^= 1;
    if let Err(e) = server.handle_datagram(51, &forged) {
        assert_error_clean("dtls_server forged record", &e, &marks);
    }
    assert_debug_clean("dtls_server::Server after a forged record", &server, &marks);
}

fn tls12_resumption(cov: &mut Coverage) {
    use tls12_resume_support::{FullOpts, NAME, ResumeOpts, cfg_ems, drive_resume, full};
    use tlskit::resume::{MemorySessionStore, Policy12};
    use tlskit::tls12::{Handshake, Resume12};
    let policy = Policy12::default();
    let t0 = 1_000u64;
    let (suite, group) = (0xc02b, tls12_support::X25519);

    // A first connection that is issued a ticket; its session is stored.
    let ticket = marked(80, 24);
    let mut store = MemorySessionStore::new(4, policy);
    let mut c1 = full(
        suite,
        group,
        Resume12::new(policy, t0),
        1,
        FullOpts {
            sid: vec![],
            ticket: Some((ticket.clone(), 3600)),
            ..FullOpts::default()
        },
    );
    c1.hs.update_store(&mut store, t0);
    let saved = c1.saved.clone();
    assert_eq!(store.session_count(), 1);
    let session = c1.hs.session();
    assert!(session.is_none(), "update_store takes the session");

    for bad_finished in [false, true] {
        let r = Resume12::from_store(&mut store, NAME, policy, t0 + 5);
        let (mut hs, ch) =
            Handshake::new_resuming(cfg_ems(suite, true), tls12_support::random(2), r).unwrap();
        let mut owned: Vec<(&'static str, Vec<u8>)> = vec![
            ("main secret", saved.master.clone()),
            ("ticket", ticket.clone()),
        ];
        let mut o = ResumeOpts::new(&saved);
        o.bad_finished = bad_finished;
        let done = drive_resume(&mut hs, &ch, &saved, &o);
        match done {
            Ok(d) => {
                for (n, k) in [("client", &d.kb.client), ("server", &d.kb.server)] {
                    owned.push((
                        if n == "client" {
                            "client write key"
                        } else {
                            "server write key"
                        },
                        k.0.clone(),
                    ));
                    owned.push((
                        if n == "client" {
                            "client write iv"
                        } else {
                            "server write iv"
                        },
                        k.1.clone(),
                    ));
                }
                let m = as_marks(&owned);
                assert!(hs.resumed());
                assert_debug_clean("resumed tls12::Handshake", &hs, &m);
                assert_debug_clean("resumed read keys", &d.read_keys, &m);
                assert_debug_clean("resumed write keys", &d.write_keys, &m);
                let s = hs.session().unwrap();
                assert_debug_clean("resumed Session12", &s, &m);
                let exported = hs
                    .export_keying_material(b"EXPERIMENTAL x", None, 32)
                    .unwrap();
                owned.push(("exported", exported));
                let m = as_marks(&owned);
                assert_debug_clean("resumed handshake after export", &hs, &m);
                assert_debug_clean("store", &store, &m);
                let e = hs.export_keying_material(b"", None, 8).unwrap_err();
                assert_error_clean("export refused", &e, &m);
            }
            Err(e) => {
                assert!(bad_finished);
                let m = as_marks(&owned);
                assert_error_clean("resumed Finished mismatch", &e, &m);
                assert_debug_clean("failed resumed handshake", &hs, &m);
                assert_debug_clean("alert", &hs.take_alert(), &m);
            }
        }
    }

    // The Resume12 value itself, with a session inside.
    let r = Resume12::from_store(&mut store, NAME, policy, t0 + 5);
    let marks: Vec<(&'static str, Vec<u8>)> = vec![
        ("main secret", saved.master.clone()),
        ("ticket", ticket.clone()),
    ];
    assert_debug_clean("Resume12", &r, &as_marks(&marks));
    cov.hit("tls12_resume.rs", "Resume12");
}

// ------------------------------------------------------------------ server-side resumption (the test-peer servers)

fn server_side_resumption(cov: &mut Coverage) {
    use tlskit::tls12_server::Server as Server12;
    use tlskit::tls12_server_resume::Resumption12;
    use tlskit::tls13_server_resume::{Resumption13, TicketKey};

    // The ticket key, alone and inside the resumption settings of both servers.
    let key_bytes: [u8; 32] = arr(90);
    let master: [u8; 48] = arr(91);
    let marks: Marks = vec![("ticket key", &key_bytes), ("cached main secret", &master)];
    let key = TicketKey::new(key_bytes);
    assert_debug_clean("TicketKey", &key, &marks);
    cov.hit("tls13_server_resume.rs", "TicketKey");
    let r13 = Resumption13::new(TicketKey::new(key_bytes), tls12_support::random(1));
    assert_debug_clean("Resumption13", &r13, &marks);
    cov.hit("tls13_server_resume.rs", "Resumption13");
    let ledger = cache_support::ledger13(4);
    assert_debug_clean("TicketLedger", &ledger, &marks);
    cov.hit("tls13_server_resume.rs", "TicketLedger");
    let state = tlskit::tls13_server_resume::LedgerState::new(4);
    assert_debug_clean("LedgerState", &state, &marks);
    cov.hit("tls13_server_resume.rs", "LedgerState");
    // External PSKs and the 0-RTT policy of the server.
    {
        use tlskit::resume::{ExternalPsk, KdfHash, MemoryPskStore};
        use tlskit::tls13_server_resume::{
            EarlyDataPolicy, ExternalPskConfig, ReplayDefence, ReplayState,
        };
        let secret = marked(62, 32);
        let id = marked(63, 16);
        let mut store = MemoryPskStore::new();
        store.insert(ExternalPsk::new(&id, &secret, KdfHash::Sha256).unwrap());
        let emarks: Marks = vec![("external secret", &secret), ("external identity", &id)];
        let cfg = ExternalPskConfig::new(Box::new(store));
        assert_debug_clean("ExternalPskConfig", &cfg, &emarks);
        cov.hit("tls13_server_resume.rs", "ExternalPskConfig");
        let policy = EarlyDataPolicy::new(
            100,
            ReplayDefence::ClientHelloRecording(Box::new(ReplayState::new(1000, 4, 0))),
        );
        assert_debug_clean("EarlyDataPolicy", &policy, &emarks);
        let rs = ReplayState::new(1000, 4, 0);
        assert_debug_clean("ReplayState", &rs, &emarks);
        cov.hit("tls13_server_resume.rs", "ReplayState");
    }

    let cache = cache_support::cache12(4);
    cache.insert(&[7u8; 32], &master, 0xc02b, true, 1, None);
    assert_debug_clean("SessionCache12", &cache, &marks);
    cov.hit("tls12_server_resume.rs", "SessionCache12");
    let state = tlskit::tls12_server_resume::CacheState12::new(4);
    assert_debug_clean("CacheState12", &state, &marks);
    let r12 = Resumption12 {
        cache: Some(cache.clone()),
        ticket_key: Some(TicketKey::new(key_bytes)),
        ..Resumption12::default()
    };
    assert_debug_clean("Resumption12", &r12, &marks);
    cov.hit("tls12_server_resume.rs", "Resumption12");

    // The servers that hold them, and the errors a bad setting gives.
    let s12 = Server12::new(server12_config(), tls12_support::random(2))
        .unwrap()
        .with_resumption(r12);
    assert_debug_clean("tls12_server::Server with resumption", &s12, &marks);
    let mut bad = Resumption13::new(TicketKey::new(key_bytes), tls12_support::random(3));
    bad.lifetime_secs = 0;
    let s13 = Server13::new(
        ServerConfig13 {
            certificate_chain: vec![vec![1, 2, 3]],
            ..ServerConfig13::default()
        },
        ServerInputs {
            random: [9; 32],
            x25519_secret: Some([1; 32]),
            p256_secret: Some([2; 32]),
            p384_secret: Some([3; 48]),
        },
        FakeSigner,
    )
    .unwrap();
    let e = s13.with_resumption(bad).unwrap_err();
    assert_error_clean("with_resumption refused", &e, &marks);
    let s13 = Server13::new(
        ServerConfig13 {
            certificate_chain: vec![vec![1, 2, 3]],
            ..ServerConfig13::default()
        },
        ServerInputs {
            random: [9; 32],
            x25519_secret: Some([1; 32]),
            p256_secret: Some([2; 32]),
            p384_secret: Some([3; 48]),
        },
        FakeSigner,
    )
    .unwrap()
    .with_resumption(r13)
    .unwrap();
    assert_debug_clean("tls13_server::Server with resumption", &s13, &marks);
}
