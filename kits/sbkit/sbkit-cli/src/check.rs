//! `sbkit-cli check`: one image digest (or the digest of a PE file) against `db` and `dbx` dumps, and the image's
//! `.sbat` section against an `SbatLevel` payload, with each step recorded as data and rendered as text or JSON.
//!
//! What it models: the hash rules of UEFI 2.11 32.5.3.3 (dbx wins) and shim's SBAT comparison. What it does not do:
//! verify any PKCS #7 signature or X.509 chain, so no certificate entry is ever evaluated. An image is not reported "allowed"
//! while `dbx` holds entries that could forbid it and were not checked. It reads files only, never writes, and caps every input and every list it prints.
#![allow(clippy::too_many_lines, clippy::similar_names)] // one straight-line report; `db` and `dbx` are UEFI's names

use std::fmt::Write as _;
use std::io::Read;

use efikit::sig::{Database, SignatureType};
use pekit::digest::Trailing;
use pekit::{Image, Limits};
use sbkit::hash::{HashAlg, HashEntry};
use sbkit::sbat::{self, Verdict};

use crate::sha256::Sha256;

/// Largest PE file read (256 MiB), signature database (64 MiB) and SBAT text (1 MiB).
const MAX_IMAGE: u64 = 256 << 20;
const MAX_DB: u64 = 64 << 20;
const MAX_TEXT: u64 = 1 << 20;
/// Most matches, SBAT rows or certificate entries listed in one step; the rest are counted.
const LIST_CAP: usize = 16;
/// Longest string copied from an input into the output.
const STR_CAP: usize = 96;

pub const EXIT_CLEAN: u8 = 0;
pub const EXIT_REVOKED: u8 = 3;

/// The inputs, parsed from the command line.
#[derive(Default)]
pub struct Args {
    pub image: Option<String>,
    pub digest: Option<String>,
    pub db: Option<String>,
    pub dbx: Option<String>,
    pub sbat_section: Option<String>,
    pub sbat_level: Option<String>,
    pub json: bool,
}

/// One recorded step: what was asked, where the rule comes from, and what came out.
struct Step {
    id: &'static str,
    anchor: &'static str,
    result: String,
    detail: String,
}

#[derive(Default)]
struct Report {
    steps: Vec<Step>,
    decision: &'static str,
    sbat: &'static str,
    caveats: Vec<String>,
    revoked: bool,
}

impl Report {
    fn step(&mut self, id: &'static str, anchor: &'static str, result: &str, detail: String) {
        self.steps.push(Step {
            id,
            anchor,
            result: result.to_string(),
            detail,
        });
    }
}

const NOT_EVALUATED: [&str; 4] = [
    "PKCS #7 signature verification (no signature in the image is checked)",
    "X.509 certificate chains: no EFI_CERT_X509 entry in db or dbx is matched against any certificate",
    "EFI_CERT_X509_SHA256/384/512 revocation entries (needs the To-Be-Signed hash of each chain certificate)",
    "timestamps (dbt), Secure Boot mode variables, key enrolment and authenticated variable updates",
];

const MODEL: &str = "Models the policy UEFI 2.11 describes (32.5.3.3, dbx wins) and shim's SBAT comparison. \
It does not reproduce any one firmware: where UEFI leaves a point to the firmware, firmware may differ.";

fn read_capped(path: &str, cap: u64) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut buf = Vec::new();
    f.take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{path}: {e}"))?;
    if buf.len() as u64 > cap {
        return Err(format!("{path}: larger than the {cap}-byte cap"));
    }
    Ok(buf)
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || s.is_empty() || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn clip(s: &str) -> String {
    let mut out: String = s.chars().take(STR_CAP).collect();
    if s.chars().count() > STR_CAP {
        out.push_str("...");
    }
    out
}

fn alg_of(kind: SignatureType) -> Option<HashAlg> {
    match kind {
        SignatureType::Sha1 => Some(HashAlg::Sha1),
        SignatureType::Sha224 => Some(HashAlg::Sha224),
        SignatureType::Sha256 => Some(HashAlg::Sha256),
        SignatureType::Sha384 => Some(HashAlg::Sha384),
        SignatureType::Sha512 => Some(HashAlg::Sha512),
        _ => None,
    }
}

fn alg_name(a: HashAlg) -> &'static str {
    match a {
        HashAlg::Sha1 => "SHA-1",
        HashAlg::Sha224 => "SHA-224",
        HashAlg::Sha256 => "SHA-256",
        HashAlg::Sha384 => "SHA-384",
        HashAlg::Sha512 => "SHA-512",
    }
}

/// What a signature database dump holds, counted by kind. Hash entries borrow from the dump.
struct Db<'a> {
    hashes: Vec<HashEntry<'a>>,
    lists: usize,
    x509: usize,
    x509_sha: usize,
    other: usize,
    bad_size: usize,
}

fn summarize(bytes: &[u8]) -> Result<Db<'_>, String> {
    let mut db = Db {
        hashes: Vec::new(),
        lists: 0,
        x509: 0,
        x509_sha: 0,
        other: 0,
        bad_size: 0,
    };
    for list in Database::new(bytes) {
        let list = list.map_err(|e| format!("signature list: {e:?}"))?;
        db.lists += 1;
        let n = list.signatures().count();
        match list.kind() {
            SignatureType::X509 => db.x509 += n,
            SignatureType::X509Sha256 | SignatureType::X509Sha384 | SignatureType::X509Sha512 => {
                db.x509_sha += n;
            }
            kind => match alg_of(kind) {
                Some(alg) => {
                    for s in list.signatures() {
                        match HashEntry::new(*s.owner.as_bytes(), alg, s.data) {
                            Ok(e) => db.hashes.push(e),
                            Err(_) => db.bad_size += 1,
                        }
                    }
                }
                None => db.other += n,
            },
        }
    }
    Ok(db)
}

fn counts(name: &str, db: &Db<'_>) -> String {
    format!(
        "{name}: {} lists, {} hash entries, {} X.509 certificates, {} X.509 revocation entries, {} other, {} wrong-sized",
        db.lists,
        db.hashes.len(),
        db.x509,
        db.x509_sha,
        db.other,
        db.bad_size
    )
}

/// Whether `dbx` holds entries this tool did not check that could forbid the image: entries of another or wrong-sized
/// kind, or certificate entries unless the image is known to carry no signature (a bare digest says nothing about that).
fn unchecked_dbx(dbx: Option<&Db<'_>>, image: Option<&Image<'_>>, alg: HashAlg) -> bool {
    let unsigned = image.is_some_and(|i| i.certificates().is_none());
    // Only one digest was looked up, so a hash entry of another algorithm was not asked about.
    dbx.is_some_and(|d| {
        d.other + d.bad_size > 0
            || d.hashes.iter().any(|e| e.alg() != alg)
            || (d.x509 + d.x509_sha > 0 && !unsigned)
    })
}

/// Every entry equal to `digest` of `alg`: the first `LIST_CAP` described, the rest counted.
fn matches(db: &Db<'_>, alg: HashAlg, digest: &[u8]) -> (usize, String) {
    let mut found = 0usize;
    let mut text = String::new();
    for (i, e) in db.hashes.iter().enumerate() {
        if e.alg() == alg && e.digest() == digest {
            found += 1;
            if found <= LIST_CAP {
                let _ = write!(
                    text,
                    "hash entry {i} (owner {}); ",
                    efikit::Guid::from_bytes(e.owner())
                );
            }
        }
    }
    if found > LIST_CAP {
        let _ = write!(text, "and {} more", found - LIST_CAP);
    }
    (found, text)
}

fn sha256_of_image(image: &Image<'_>) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    image
        .digest_update(Trailing::Hash, |b| h.update(b))
        .map_err(|e| format!("image digest: {e}"))?;
    Ok(h.finalize())
}

fn sbat_section<'a>(image: &Image<'a>) -> Result<Option<&'a [u8]>, String> {
    for s in image.sections().sections() {
        let name = s.name_bytes();
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        if &name[..end] == b".sbat" {
            let r = s
                .checked_raw_range(image.bytes().len())
                .map_err(|e| format!(".sbat section: {e}"))?;
            if r.end - r.start > MAX_TEXT {
                return Err(".sbat section larger than the 1 MiB cap".into());
            }
            let (a, b) = (usize::try_from(r.start), usize::try_from(r.end));
            return match (a, b) {
                (Ok(a), Ok(b)) => Ok(Some(&image.bytes()[a..b])),
                _ => Err(".sbat section range does not fit".into()),
            };
        }
    }
    Ok(None)
}

/// Run the check. Returns the rendered output and the exit status.
pub fn run(args: &Args) -> Result<(String, u8), String> {
    if args.image.is_some() == args.digest.is_some() {
        return Err("give exactly one of --image and --digest".into());
    }
    if args.image.is_none() && args.sbat_section.is_none() && args.sbat_level.is_some() {
        return Err("--sbat-level needs --image or --sbat-section".into());
    }
    let mut r = Report {
        decision: "no-hash-decision",
        sbat: "not-compared",
        ..Report::default()
    };
    let mut image_bytes = None;
    if let Some(p) = &args.image {
        image_bytes = Some(read_capped(p, MAX_IMAGE)?);
    }
    let image = match &image_bytes {
        Some(b) => Some(Image::parse(b, &Limits::default()).map_err(|e| format!("image: {e}"))?),
        None => None,
    };

    // Step 1: the digest.
    let (alg, digest): (HashAlg, Vec<u8>) = if let Some(img) = &image {
        let d = sha256_of_image(img)?;
        r.step(
            "image.digest",
            "UEFI 2.11 32.2.3 (defers to the Authenticode PE image hash); pekit digest ranges",
            "computed",
            format!(
                "SHA-256 {} over the Authenticode ranges, trailing data hashed (pekit's default); only SHA-256 is computed, \
                 an image whose signature uses another digest algorithm needs --digest",
                hex(&d)
            ),
        );
        (HashAlg::Sha256, d.to_vec())
    } else {
        let d = parse_hex(args.digest.as_deref().unwrap_or_default())
            .ok_or("--digest is not hexadecimal")?;
        let alg = [
            HashAlg::Sha1,
            HashAlg::Sha224,
            HashAlg::Sha256,
            HashAlg::Sha384,
            HashAlg::Sha512,
        ]
        .into_iter()
        .find(|a| a.len() == d.len())
        .ok_or("--digest length is not 20, 28, 32, 48 or 64 bytes")?;
        r.step(
            "image.digest",
            "supplied by the caller",
            "given",
            format!("{} {}", alg_name(alg), hex(&d)),
        );
        (alg, d)
    };

    // Step 2: the signature the image carries (never verified).
    if let Some(img) = &image {
        match img.certificates() {
            None => r.step(
                "image.signatures",
                "UEFI 2.11 32.2.2, 32.2.4.1 (certificate table, data directory entry 5)",
                "none",
                "no certificate table: an unsigned image can only be authorised by a db hash entry"
                    .into(),
            ),
            Some(t) => {
                let mut d = format!("{} certificate table entries (not verified): ", t.len());
                for e in t.entries().iter().take(LIST_CAP) {
                    let _ = write!(
                        d,
                        "type 0x{:04x} length {}; ",
                        e.certificate_type(),
                        e.length()
                    );
                }
                if t.len() > LIST_CAP {
                    let _ = write!(d, "and {} more", t.len() - LIST_CAP);
                }
                r.step(
                    "image.signatures",
                    "UEFI 2.11 32.2.4.1 Table 32.4",
                    "present-not-verified",
                    d,
                );
                r.caveats.push(
                    "the image carries signatures that were not verified; a signature present in dbx (by certificate) would also forbid it".into(),
                );
            }
        }
    }

    // Steps 3 to 6: the databases.
    let dbx_bytes = args
        .dbx
        .as_deref()
        .map(|p| read_capped(p, MAX_DB))
        .transpose()?;
    let db_bytes = args
        .db
        .as_deref()
        .map(|p| read_capped(p, MAX_DB))
        .transpose()?;
    let dbx = dbx_bytes
        .as_deref()
        .map(summarize)
        .transpose()
        .map_err(|e| format!("dbx: {e}"))?;
    let db = db_bytes
        .as_deref()
        .map(summarize)
        .transpose()
        .map_err(|e| format!("db: {e}"))?;
    let alg_note = if alg == HashAlg::Sha256 {
        ""
    } else {
        " (UEFI 32.5.3.3 A names SHA-256 only; other hash types are matched here as a stated policy choice, firmware may differ)"
    };
    let mut forbidden = false;
    if let Some(d) = &dbx {
        r.step(
            "dbx.contents",
            "UEFI 2.11 32.4.1.1",
            "read",
            counts("dbx", d),
        );
        let (n, text) = matches(d, alg, &digest);
        if n > 0 {
            forbidden = true;
            r.step(
                "dbx.hash",
                "UEFI 2.11 32.5.3.3 A: dbx holding the image hash forbids it",
                "match",
                format!("{n} matching dbx entries: {text}{alg_note}"),
            );
        } else {
            r.step(
                "dbx.hash",
                "UEFI 2.11 32.5.3.3 A",
                "no-match",
                format!(
                    "no {} entry of dbx equals the digest{alg_note}",
                    alg_name(alg)
                ),
            );
        }
        if d.x509 + d.x509_sha > 0 {
            r.step(
                "dbx.certificates",
                "UEFI 2.11 32.5.3.3 B and C",
                "not-evaluated",
                format!(
                    "{} X.509 certificate entries and {} X.509 revocation entries need the image's signing chain, which this tool does not verify",
                    d.x509, d.x509_sha
                ),
            );
        }
    }
    let mut allowed = false;
    if let Some(d) = &db {
        r.step("db.contents", "UEFI 2.11 32.4.1.1", "read", counts("db", d));
        let (n, text) = matches(d, alg, &digest);
        if n > 0 {
            allowed = true;
            r.step(
                "db.hash",
                "UEFI 2.11 32.5.3.3 step 3: db holding the image hash authorises it unless dbx forbids it",
                "match",
                format!("{n} matching db entries: {text}{alg_note}"),
            );
        } else {
            r.step(
                "db.hash",
                "UEFI 2.11 32.5.3.3 step 3",
                "no-match",
                format!(
                    "no {} entry of db equals the digest{alg_note}",
                    alg_name(alg)
                ),
            );
        }
        if d.x509 > 0 {
            r.step(
                "db.certificates",
                "UEFI 2.11 32.5.3.3 step 3, Table 32.4",
                "not-evaluated",
                format!("{} X.509 certificate entries could authorise a signature; no signature is verified here", d.x509),
            );
        }
    }
    if forbidden {
        r.decision = "forbidden-by-dbx-hash";
        r.revoked = true;
        if allowed {
            r.step(
                "precedence",
                "UEFI 2.11 32.5.3.3",
                "dbx-wins",
                "the digest is in db and in dbx; dbx wins".into(),
            );
        }
    } else if allowed && unchecked_dbx(dbx.as_ref(), image.as_ref(), alg) {
        r.caveats.push(
            "the digest is in db, but dbx holds entries that were not checked and could forbid the image, so it is not reported allowed"
                .into(),
        );
    } else if allowed {
        r.decision = "allowed-by-db-hash";
        if dbx.is_none() {
            r.caveats
                .push("no dbx was given, so no revocation was checked".into());
        }
        if image.as_ref().is_some_and(|i| i.certificates().is_some()) {
            r.caveats.push(
                "allowed by hash only; any signature revoked by certificate in dbx was not checked"
                    .into(),
            );
        }
    } else if db.is_some() || dbx.is_some() {
        r.caveats.push("no hash decision: a signature chaining to a db certificate could still authorise the image".into());
    }

    // Steps 7 and 8: SBAT.
    let section_file = args
        .sbat_section
        .as_deref()
        .map(|p| read_capped(p, MAX_TEXT))
        .transpose()?;
    let section: Option<&[u8]> = match (&image, &section_file) {
        (_, Some(f)) => Some(f.as_slice()),
        (Some(img), None) => sbat_section(img)?,
        (None, None) => None,
    };
    let level_bytes = args
        .sbat_level
        .as_deref()
        .map(|p| read_capped(p, MAX_TEXT))
        .transpose()?;
    if let Some(section) = section {
        let rows = sbat::parse_image(section).map_err(|e| format!(".sbat: {e:?}"))?;
        let mut d = format!("{} rows: ", rows.len());
        for row in rows.iter().take(LIST_CAP) {
            let _ = write!(d, "{} gen {}; ", clip(row.component), clip(row.generation));
        }
        if rows.len() > LIST_CAP {
            let _ = write!(d, "and {} more", rows.len() - LIST_CAP);
        }
        r.step(
            "sbat.section",
            "shim SBAT.md, sbat.c (not UEFI policy)",
            "read",
            d,
        );
        if let Some(lb) = &level_bytes {
            let level = sbat::parse_level(lb).map_err(|e| format!("sbat level: {e:?}"))?;
            let (code, detail) = match sbat::evaluate(&rows, &level) {
                Verdict::Pass => ("pass", "no component falls below the level".to_string()),
                Verdict::Revoked {
                    component,
                    image,
                    level,
                } => {
                    r.revoked = true;
                    (
                        "revoked",
                        format!(
                            "{} generation {image} is below the level's {level}",
                            clip(component)
                        ),
                    )
                }
                Verdict::AboveMaximum { component, image } => {
                    r.revoked = true;
                    (
                        "above-maximum",
                        format!(
                            "{} generation {image} is above 65534, which shim refuses",
                            clip(component)
                        ),
                    )
                }
            };
            r.sbat = code;
            r.step(
                "sbat.compare",
                "shim sbat.c verify_single_entry: image generation below the level's is revoked",
                code,
                detail,
            );
        } else {
            r.step(
                "sbat.compare",
                "shim sbat.c",
                "not-compared",
                "no --sbat-level given".into(),
            );
        }
    } else if image.is_some() && level_bytes.is_some() {
        r.sbat = "no-section";
        r.step(
            "sbat.section",
            "shim pe.c verify_sbat_section",
            "no-section",
            "the image has no .sbat section; shim's rule differs by loader and is not modelled"
                .into(),
        );
    }

    let out = if args.json { json(&r, args) } else { text(&r) };
    let code = if r.revoked { EXIT_REVOKED } else { EXIT_CLEAN };
    Ok((out, code))
}

fn text(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "sbkit-cli check\n{MODEL}\n");
    for (i, s) in r.steps.iter().enumerate() {
        let _ = writeln!(
            o,
            "{}. {} [{}]\n   rule: {}\n   {}",
            i + 1,
            s.id,
            s.result,
            s.anchor,
            s.detail
        );
    }
    let _ = writeln!(o, "\nhash decision: {}\nsbat: {}", r.decision, r.sbat);
    for c in &r.caveats {
        let _ = writeln!(o, "caveat: {c}");
    }
    let _ = writeln!(o, "not evaluated by this tool:");
    for n in NOT_EVALUATED {
        let _ = writeln!(o, "  - {n}");
    }
    o
}

fn q(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn json(r: &Report, args: &Args) -> String {
    let mut o = String::from("{\"tool\":\"sbkit-cli\",\"command\":\"check\"");
    let _ = write!(o, ",\"model\":{}", q(MODEL));
    let _ = write!(
        o,
        ",\"inputs\":{{\"image\":{},\"digest\":{},\"db\":{},\"dbx\":{},\"sbat_section\":{},\"sbat_level\":{}}}",
        opt(args.image.as_deref()),
        opt(args.digest.as_deref()),
        opt(args.db.as_deref()),
        opt(args.dbx.as_deref()),
        opt(args.sbat_section.as_deref()),
        opt(args.sbat_level.as_deref())
    );
    o.push_str(",\"steps\":[");
    for (i, s) in r.steps.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        let _ = write!(
            o,
            "{{\"id\":{},\"rule\":{},\"result\":{},\"detail\":{}}}",
            q(s.id),
            q(s.anchor),
            q(&s.result),
            q(&s.detail)
        );
    }
    let _ = write!(
        o,
        "],\"hash_decision\":{},\"sbat\":{}",
        q(r.decision),
        q(r.sbat)
    );
    o.push_str(",\"caveats\":[");
    o.push_str(&r.caveats.iter().map(|c| q(c)).collect::<Vec<_>>().join(","));
    o.push_str("],\"not_evaluated\":[");
    o.push_str(
        &NOT_EVALUATED
            .iter()
            .map(|c| q(c))
            .collect::<Vec<_>>()
            .join(","),
    );
    let _ = writeln!(o, "],\"revoked\":{}}}", r.revoked);
    o
}

fn opt(s: Option<&str>) -> String {
    s.map_or_else(|| "null".into(), |s| q(&clip(s)))
}
