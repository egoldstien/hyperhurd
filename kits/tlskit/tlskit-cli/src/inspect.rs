//! `tlskit inspect FILE|-` and `tlskit cert FILE`: decode a captured byte stream, or show a certificate, without
//! connecting. Everything is read through the crate's own bounds-checked decoders; garbage is reported, never a panic.

use std::io::Read;

use tlskit::Alert;
use tlskit::dtls_frag::Fragment;
use tlskit::record::{ContentType, parse_dtls_header, parse_tls_header};
use tlskit::tls12_msg;
use tlskit::wire::Reader;

use crate::args::{Args, Flag, Spec};
use crate::certs;
use crate::common::chain_json;
use crate::hello::{parse_client_hello, parse_server_hello};
use crate::json::Json;
use crate::names::{self, hex, unhex};
use crate::out::exit;

/// The largest input read.
pub const MAX_INPUT: u64 = 16 * 1024 * 1024;

/// The `--help` of `inspect`.
#[must_use]
pub fn spec() -> Spec {
    Spec {
        name: "inspect",
        summary: "Decode a captured TLS record stream (or, with --dtls, DTLS datagrams) from a file or stdin (`-`):\nrecord headers, handshake messages with extensions by name, alerts. Hex text or raw bytes (auto-detected).\nEncrypted records are shown as such; nothing is decrypted.",
        positionals: &["FILE|-"],
        flags: vec![
            Flag {
                name: "dtls",
                value: None,
                help: "the input is DTLS 1.2 records (13-octet headers), e.g. one datagram",
            },
            Flag {
                name: "format",
                value: Some("auto|hex|raw"),
                help: "input encoding (default auto: hex digits and whitespace only means hex)",
            },
            Flag {
                name: "json",
                value: None,
                help: "one JSON object with the records instead of text",
            },
        ],
    }
}

/// The `--help` of `cert`.
#[must_use]
pub fn cert_spec() -> Spec {
    Spec {
        name: "cert",
        summary: "Show every certificate of a PEM or DER file: subject, issuer, validity, key and names (DISPLAY ONLY, nothing is validated), SHA-256 fingerprints and the --pin text.",
        positionals: &["FILE|-"],
        flags: vec![Flag {
            name: "json",
            value: None,
            help: "JSON instead of text",
        }],
    }
}

fn read_input(path: &str) -> Result<Vec<u8>, String> {
    let mut v = Vec::new();
    if path == "-" {
        std::io::stdin()
            .lock()
            .take(MAX_INPUT + 1)
            .read_to_end(&mut v)
            .map_err(|e| format!("stdin: {e}"))?;
    } else {
        let f = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
        f.take(MAX_INPUT + 1)
            .read_to_end(&mut v)
            .map_err(|e| format!("{path}: {e}"))?;
    }
    if v.len() as u64 > MAX_INPUT {
        return Err(format!("input is larger than {MAX_INPUT} octets"));
    }
    Ok(v)
}

/// Decodes the input encoding: hex text (whitespace ignored) or raw octets.
///
/// # Errors
///
/// A forced `hex` format with a bad digit or an odd count.
pub fn decode_input(data: &[u8], format: &str) -> Result<Vec<u8>, String> {
    let looks_hex = !data.is_empty()
        && data
            .iter()
            .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace());
    match format {
        "raw" => Ok(data.to_vec()),
        "hex" | "auto" if format == "hex" || looks_hex => {
            let text: String = data
                .iter()
                .filter(|b| !b.is_ascii_whitespace())
                .map(|b| char::from(*b))
                .collect();
            unhex(&text).ok_or_else(|| {
                "the hex input has a bad digit or an odd number of digits".to_owned()
            })
        }
        _ => Ok(data.to_vec()),
    }
}

/// One record of the output.
#[derive(Clone, Debug)]
pub struct Item {
    /// The record or message header line.
    pub head: String,
    /// The detail lines.
    pub lines: Vec<String>,
}

fn short(b: &[u8]) -> String {
    if b.len() <= 48 {
        hex(b)
    } else {
        format!("{}... ({} octets)", hex(&b[..48]), b.len())
    }
}

fn list16(data: &[u8], f: impl Fn(u16) -> String) -> Option<String> {
    let mut r = Reader::new(data);
    let mut l = r.vec16().ok()?;
    r.finish().ok()?;
    let mut v = Vec::new();
    while !l.is_empty() {
        v.push(f(l.u16().ok()?));
    }
    Some(v.join(", "))
}

/// A one-line decoding of an extension body. `from_server` selects the server forms where they differ.
#[must_use]
pub fn extension_line(typ: u16, data: &[u8], from_server: bool) -> String {
    let decoded: Option<String> = (|| match typ {
        0 if data.is_empty() => Some("(acknowledged)".to_owned()),
        0 => {
            let mut r = Reader::new(data);
            let mut l = r.vec16().ok()?;
            r.finish().ok()?;
            let mut v = Vec::new();
            while !l.is_empty() {
                let t = l.u8().ok()?;
                let n = l.vec16().ok()?;
                v.push(format!(
                    "type {t}: {}",
                    String::from_utf8_lossy(n.peek_rest()).escape_debug()
                ));
            }
            Some(v.join(", "))
        }
        10 => list16(data, names::group),
        13 | 50 => list16(data, names::scheme),
        11 => {
            let mut r = Reader::new(data);
            let l = r.vec8().ok()?;
            Some(hex(l.peek_rest()))
        }
        16 => {
            let mut r = Reader::new(data);
            let mut l = r.vec16().ok()?;
            r.finish().ok()?;
            let mut v = Vec::new();
            while !l.is_empty() {
                v.push(
                    String::from_utf8_lossy(l.vec8().ok()?.peek_rest())
                        .escape_debug()
                        .to_string(),
                );
            }
            Some(v.join(", "))
        }
        43 if from_server => {
            let mut r = Reader::new(data);
            let v = r.u16().ok()?;
            r.finish().ok()?;
            Some(names::version_field(v))
        }
        43 => {
            let mut r = Reader::new(data);
            let mut l = r.vec8().ok()?;
            r.finish().ok()?;
            let mut v = Vec::new();
            while !l.is_empty() {
                v.push(names::version_field(l.u16().ok()?));
            }
            Some(v.join(", "))
        }
        51 => {
            let mut r = Reader::new(data);
            if from_server && data.len() == 2 {
                return Some(format!(
                    "HelloRetryRequest selects {}",
                    names::group(r.u16().ok()?)
                ));
            }
            if from_server {
                let g = r.u16().ok()?;
                let k = r.vec16().ok()?;
                r.finish().ok()?;
                return Some(format!("{} ({} octets)", names::group(g), k.remaining()));
            }
            let mut l = r.vec16().ok()?;
            r.finish().ok()?;
            let mut v = Vec::new();
            while !l.is_empty() {
                let g = l.u16().ok()?;
                let k = l.vec16().ok()?;
                v.push(format!("{} ({} octets)", names::group(g), k.remaining()));
            }
            Some(v.join(", "))
        }
        45 => {
            let mut r = Reader::new(data);
            let l = r.vec8().ok()?;
            Some(
                l.peek_rest()
                    .iter()
                    .map(|m| match m {
                        0 => "psk_ke".to_owned(),
                        1 => "psk_dhe_ke".to_owned(),
                        o => format!("mode {o}"),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        }
        23 if data.is_empty() => Some("(present)".to_owned()),
        0xff01 => Some(format!("renegotiation data {}", short(data))),
        _ => None,
    })();
    decoded.unwrap_or_else(|| format!("{} octets: {}", data.len(), short(data)))
}

fn extensions(exts: &[(u16, &[u8])], from_server: bool, lines: &mut Vec<String>) {
    lines.push(format!("extensions ({}):", exts.len()));
    for (t, d) in exts {
        lines.push(format!(
            "  {}: {}",
            names::extension(*t),
            extension_line(*t, d, from_server)
        ));
    }
}

fn describe_certificates(der_list: &[&[u8]], lines: &mut Vec<String>) {
    lines.push(format!("{} certificate(s), display only:", der_list.len()));
    for (i, der) in der_list.iter().enumerate() {
        lines.push(format!("  [{i}]"));
        for l in certs::describe(der).lines() {
            lines.push(format!("      {l}"));
        }
    }
}

fn certificate13(body: &[u8]) -> Option<Vec<&[u8]>> {
    let mut r = Reader::new(body);
    r.vec8().ok()?;
    let mut list = r.vec24().ok()?;
    r.finish().ok()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let c = list.vec24().ok()?;
        list.vec16().ok()?;
        out.push(c.peek_rest());
    }
    Some(out)
}

/// Decodes one handshake message body into text lines.
#[must_use]
pub fn describe_message(msg_type: u8, body: &[u8], dtls: bool) -> Vec<String> {
    let mut lines = Vec::new();
    match msg_type {
        1 => match parse_client_hello(body, dtls) {
            Ok(h) => {
                lines.push(format!(
                    "legacy_version {}",
                    names::version_field(h.version)
                ));
                lines.push(format!("random {}", hex(h.random)));
                lines.push(format!(
                    "session_id {}",
                    if h.session_id.is_empty() {
                        "(empty)".to_owned()
                    } else {
                        hex(h.session_id)
                    }
                ));
                if let Some(c) = h.cookie {
                    lines.push(format!(
                        "cookie {}",
                        if c.is_empty() {
                            "(empty)".to_owned()
                        } else {
                            short(c)
                        }
                    ));
                }
                lines.push(format!("cipher_suites ({}):", h.suites.len()));
                for s in &h.suites {
                    lines.push(format!("  {}", names::suite(*s)));
                }
                lines.push(format!("compression_methods {}", hex(h.compression)));
                extensions(&h.extensions, false, &mut lines);
            }
            Err(e) => lines.push(format!(
                "(malformed ClientHello: {e:?}; {} octets)",
                body.len()
            )),
        },
        2 => match parse_server_hello(body) {
            Ok(h) => {
                lines.push(format!(
                    "legacy_version {}",
                    names::version_field(h.version)
                ));
                lines.push(format!("random {}", hex(h.random)));
                lines.push(format!(
                    "session_id {}",
                    if h.session_id.is_empty() {
                        "(empty)".to_owned()
                    } else {
                        hex(h.session_id)
                    }
                ));
                lines.push(format!("cipher_suite {}", names::suite(h.suite)));
                lines.push(format!("compression_method {}", h.compression));
                extensions(&h.extensions, true, &mut lines);
            }
            Err(e) => lines.push(format!(
                "(malformed ServerHello: {e:?}; {} octets)",
                body.len()
            )),
        },
        11 => {
            if let Ok(c) = tls12_msg::decode_certificate(body) {
                describe_certificates(&c, &mut lines);
            } else if let Some(c) = certificate13(body) {
                describe_certificates(&c, &mut lines);
            } else {
                lines.push(format!("(malformed Certificate; {} octets)", body.len()));
            }
        }
        4 => lines.push(format!("{} octets (ticket contents not shown)", body.len())),
        _ => lines.push(format!("{} octets", body.len())),
    }
    lines
}

fn describe_alert(frag: &[u8]) -> String {
    match frag {
        [level, desc] => format!(
            "alert {} {}",
            match level {
                1 => "warning".to_owned(),
                2 => "fatal".to_owned(),
                o => format!("level {o}"),
            },
            names::alert_name(Alert::from_u8(*desc))
        ),
        _ => format!(
            "alert record with {} octets (encrypted or malformed)",
            frag.len()
        ),
    }
}

fn ct_name(c: ContentType) -> &'static str {
    match c {
        ContentType::ChangeCipherSpec => "change_cipher_spec",
        ContentType::Alert => "alert",
        ContentType::Handshake => "handshake",
        ContentType::ApplicationData => "application_data",
    }
}

/// Decodes a TLS record stream (or DTLS datagram records) into items. Never panics: the first unframeable octet ends
/// the walk with a note.
#[must_use]
pub fn inspect_stream(data: &[u8], dtls: bool) -> Vec<Item> {
    let mut items = Vec::new();
    let mut pos = 0;
    let mut encrypted = false;
    let mut hs: Vec<u8> = Vec::new();
    let mut n = 0usize;
    while pos < data.len() {
        let rest = &data[pos..];
        let (ct, version, epoch, len, hdr, extra) = if dtls {
            match parse_dtls_header(rest) {
                Ok(h) => (
                    h.content_type,
                    h.version,
                    h.epoch,
                    usize::from(h.length),
                    13,
                    format!(" epoch {} seq {}", h.epoch, h.sequence),
                ),
                Err(e) => {
                    items.push(Item {
                        head: format!(
                            "octet {pos}: not a DTLS record ({e:?}); {} octets left",
                            rest.len()
                        ),
                        lines: vec![],
                    });
                    break;
                }
            }
        } else {
            match parse_tls_header(rest) {
                Ok(h) => (
                    h.content_type,
                    h.version,
                    0,
                    usize::from(h.length),
                    5,
                    String::new(),
                ),
                Err(e) => {
                    items.push(Item {
                        head: format!(
                            "octet {pos}: not a TLS record ({e:?}); {} octets left",
                            rest.len()
                        ),
                        lines: vec![],
                    });
                    break;
                }
            }
        };
        let end = hdr + len;
        let complete = rest.len() >= end;
        let frag = &rest[hdr..end.min(rest.len())];
        n += 1;
        let mut item = Item {
            head: format!(
                "record {n}: {} {}{} length {len}",
                ct_name(ct),
                names::version_field(version),
                extra
            ),
            lines: Vec::new(),
        };
        if !complete {
            item.lines.push(format!(
                "truncated: the header says {len} octets, {} are present",
                frag.len()
            ));
        }
        let enc_now = encrypted || (dtls && epoch > 0);
        match ct {
            ContentType::ChangeCipherSpec => {
                item.lines
                    .push("ChangeCipherSpec: records that follow are protected".to_owned());
                encrypted = true;
            }
            ContentType::Alert => item.lines.push(if enc_now {
                format!("encrypted alert, {} octets", frag.len())
            } else {
                describe_alert(frag)
            }),
            ContentType::ApplicationData => item.lines.push(format!(
                "application data (encrypted), {} octets",
                frag.len()
            )),
            ContentType::Handshake if enc_now => item
                .lines
                .push(format!("encrypted handshake record, {} octets", frag.len())),
            ContentType::Handshake if dtls => match Fragment::parse_all(frag) {
                Ok(frs) => {
                    for f in frs {
                        let name = names::handshake_type(f.msg_type);
                        let whole =
                            f.fragment_offset == 0 && f.body.len() as u64 == u64::from(f.length);
                        item.lines.push(format!(
                            "{name} message_seq {} length {} fragment offset {} of {} octets",
                            f.message_seq,
                            f.length,
                            f.fragment_offset,
                            f.body.len()
                        ));
                        if whole {
                            for l in describe_message(f.msg_type, f.body, true) {
                                item.lines.push(format!("  {l}"));
                            }
                        }
                    }
                }
                Err(e) => item
                    .lines
                    .push(format!("(malformed DTLS handshake fragment: {e:?})")),
            },
            ContentType::Handshake => {
                hs.extend_from_slice(frag);
                loop {
                    if hs.len() < 4 {
                        break;
                    }
                    let l =
                        (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
                    if hs.len() < 4 + l {
                        item.lines.push(format!(
                            "{}: incomplete, {} of {} octets (may continue in a later record)",
                            names::handshake_type(hs[0]),
                            hs.len() - 4,
                            l
                        ));
                        break;
                    }
                    item.lines
                        .push(format!("{} length {l}", names::handshake_type(hs[0])));
                    for line in describe_message(hs[0], &hs[4..4 + l], false) {
                        item.lines.push(format!("  {line}"));
                    }
                    hs.drain(..4 + l);
                }
                if !hs.is_empty() && hs.len() < 4 {
                    item.lines.push(format!(
                        "{} octets of a handshake header (continues later)",
                        hs.len()
                    ));
                }
            }
        }
        items.push(item);
        if !complete {
            break;
        }
        pos += end;
    }
    items
}

/// Runs `inspect`.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let json = args.flag("json");
    let fail = |code: i32, m: String| {
        if json {
            println!(
                "{}",
                Json::obj(vec![
                    ("event", Json::str("result")),
                    ("outcome", Json::str("error")),
                    ("exit_code", Json::UInt(code as u64)),
                    ("error", Json::str(m.clone()))
                ])
                .encode()
            );
        }
        eprintln!("tlskit: {m}");
        code
    };
    let format = args.value("format").unwrap_or("auto");
    if !["auto", "hex", "raw"].contains(&format) {
        return fail(
            exit::USAGE,
            format!("--format: `{format}` is not auto, hex or raw"),
        );
    }
    let raw = match read_input(&args.positionals[0]) {
        Ok(v) => v,
        Err(e) => return fail(exit::IO, e),
    };
    let data = match decode_input(&raw, format) {
        Ok(v) => v,
        Err(e) => return fail(exit::FAILURE, e),
    };
    let items = inspect_stream(&data, args.flag("dtls"));
    if json {
        let recs = items
            .iter()
            .map(|i| {
                Json::obj(vec![
                    ("record", Json::str(i.head.clone())),
                    (
                        "lines",
                        Json::Arr(i.lines.iter().map(|l| Json::str(l.clone())).collect()),
                    ),
                ])
            })
            .collect();
        println!(
            "{}",
            Json::obj(vec![
                ("event", Json::str("inspect")),
                ("octets", Json::UInt(data.len() as u64)),
                ("records", Json::Arr(recs))
            ])
            .encode()
        );
    } else {
        println!("{} octets, {} record(s)", data.len(), items.len());
        for i in &items {
            println!("{}", i.head);
            for l in &i.lines {
                println!("    {l}");
            }
        }
    }
    exit::OK
}

/// Runs `cert`.
#[must_use]
pub fn run_cert(args: &Args) -> i32 {
    let raw = match read_input(&args.positionals[0]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("tlskit: {e}");
            return exit::IO;
        }
    };
    let chain = match certs::certificates_from_bytes(&raw) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("tlskit: {e}");
            return exit::FAILURE;
        }
    };
    if args.flag("json") {
        println!(
            "{}",
            Json::obj(vec![
                ("event", Json::str("cert")),
                ("certificates", chain_json(&chain))
            ])
            .encode()
        );
        return exit::OK;
    }
    println!("(display only: nothing here is validated)");
    for (i, der) in chain.iter().enumerate() {
        let d = certs::describe(der);
        println!("[{i}]");
        for l in d.lines() {
            println!("    {l}");
        }
        println!("    pin:      {}", d.pin());
        if let Some(k) = d.spki_sha256 {
            println!("    pin:      spki-sha256:{}", hex(&k));
        }
    }
    exit::OK
}
