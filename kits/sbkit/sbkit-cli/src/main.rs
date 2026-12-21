//! `sbkit-cli`: two read-only questions over files the caller supplies.
//!
//! ```text
//! sbkit-cli dbx  <signature-database-file> <hex-digest>   is the digest in the dump?
//! sbkit-cli sbat <sbat-section-file> <sbatlevel-file>     is the image revoked by the level?
//! ```
//!
//! One line on stdout. Exit status: 0 not revoked, 3 revoked, 2 usage or input error. `dbx` takes the raw data of the
//! variable (an `EFI_SIGNATURE_LIST` sequence, not an authenticated-variable file); the digest algorithm is chosen
//! by the hex length (40, 56, 64, 96 or 128 digits). Signature lists of other types are skipped and counted.

use std::process::ExitCode;

mod check;
mod sha256;

use efikit::sig::{Database, SignatureType};
use sbkit::hash::{HashAlg, HashEntry, find};
use sbkit::sbat::{Verdict, evaluate, parse_image, parse_level};

const OK: u8 = 0;
const ERR: u8 = 2;
const REVOKED: u8 = 3;

fn hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn alg_for(digest_len: usize) -> Option<HashAlg> {
    [
        HashAlg::Sha1,
        HashAlg::Sha224,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ]
    .into_iter()
    .find(|a| a.len() == digest_len)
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

fn dbx(path: &str, digest_hex: &str) -> Result<u8, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let digest = hex(digest_hex).ok_or("digest is not hexadecimal")?;
    let alg = alg_for(digest.len()).ok_or("digest length is not 20, 28, 32, 48 or 64 bytes")?;
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    for list in Database::new(&bytes) {
        let list = list.map_err(|e| format!("{path}: signature list: {e:?}"))?;
        let Some(list_alg) = alg_of(list.kind()) else {
            skipped += list.signatures().count();
            continue;
        };
        for s in list.signatures() {
            // An entry of the wrong size cannot be built; count it with the skipped ones.
            match HashEntry::new(*s.owner.as_bytes(), list_alg, s.data) {
                Ok(e) => entries.push(e),
                Err(_) => skipped += 1,
            }
        }
    }
    let note = format!(
        "{} hash entries, {skipped} other entries skipped",
        entries.len()
    );
    if let Some(hit) = find(&entries, alg, &digest) {
        let owner = efikit::Guid::from_bytes(hit.owner);
        println!("revoked: entry {} of {note}, owner {owner}", hit.index);
        Ok(REVOKED)
    } else {
        println!("not revoked by this dump ({note})");
        Ok(OK)
    }
}

fn sbat(section: &str, level: &str) -> Result<u8, String> {
    let section = std::fs::read(section).map_err(|e| format!("{section}: {e}"))?;
    let level = std::fs::read(level).map_err(|e| format!("{level}: {e}"))?;
    let image = parse_image(&section).map_err(|e| format!("section: {e:?}"))?;
    let level = parse_level(&level).map_err(|e| format!("level: {e:?}"))?;
    match evaluate(&image, &level) {
        Verdict::Pass => {
            println!("pass");
            Ok(OK)
        }
        Verdict::Revoked {
            component,
            image,
            level,
        } => {
            println!("revoked: {component} generation {image} is below {level}");
            Ok(REVOKED)
        }
        Verdict::AboveMaximum { component, image } => {
            println!("refused: {component} generation {image} is above the maximum");
            Ok(REVOKED)
        }
    }
}

fn check_args(rest: &[&str]) -> Result<check::Args, String> {
    let mut a = check::Args::default();
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        if *flag == "--json" {
            a.json = true;
            continue;
        }
        let slot = match *flag {
            "--image" => &mut a.image,
            "--digest" => &mut a.digest,
            "--db" => &mut a.db,
            "--dbx" => &mut a.dbx,
            "--sbat-section" => &mut a.sbat_section,
            "--sbat-level" => &mut a.sbat_level,
            other => return Err(format!("unknown option {other}")),
        };
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if slot.replace((*value).to_string()).is_some() {
            return Err(format!("{flag} given twice"));
        }
    }
    Ok(a)
}

const USAGE: &str = "usage:\n  sbkit-cli check [--image FILE | --digest HEX] [--db FILE] [--dbx FILE] [--sbat-section FILE] [--sbat-level FILE] [--json]\n  sbkit-cli dbx <file> <hex-digest>\n  sbkit-cli sbat <section> <level>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["dbx", file, digest] => dbx(file, digest),
        ["sbat", section, level] => sbat(section, level),
        ["check", rest @ ..] => check_args(rest).and_then(|a| {
            let (out, code) = check::run(&a)?;
            print!("{out}");
            Ok(code)
        }),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("sbkit-cli: {msg}");
            ExitCode::from(ERR)
        }
    }
}
