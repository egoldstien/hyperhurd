//! `fingerprint`: SHA-256 of the DER `SubjectPublicKeyInfo` of every key block (the usual "SPKI pin").
//!
//! A public key block is hashed as the canonical DER `pemkit::spki::write_der` writes for it. A private key block is
//! hashed through its public half when the key holds one (an RSA key always does; an EC or RFC 8410 key only when
//! the file carries the optional public key: computing it needs curve arithmetic, which pemkit does not contain).
//! Certificates and other blocks are skipped (certificate parsing belongs to `x509kit`).

use crate::args::Common;
use crate::describe::sniff_der;
use crate::input::{Entry, Parsed, kind, parse, shown};
use crate::io::{CliError, Io, read_input};
use pemkit::key::{self, Encoding};
use pemkit::pem::Mode;
use pemkit::spki::{self, PublicKeyInfo, RsaPublic};
use pemkit::{Label, PrivateKey};
use std::fmt::Write as _;
use tlskit::hash::Hash;
use tlskit::sha2::Sha256;

const NO_PUBLIC: &str = "the key holds no public key and pemkit does not compute one";

fn from_private(k: &PrivateKey) -> Result<PublicKeyInfo, String> {
    let r = match k {
        PrivateKey::Rsa(r) => PublicKeyInfo::from_rsa(&RsaPublic {
            n: r.n.clone(),
            e: r.e.clone(),
        }),
        PrivateKey::Ec(e) => match &e.public {
            Some(p) => PublicKeyInfo::from_ec(&e.curve_oid, p),
            None => return Err(NO_PUBLIC.to_owned()),
        },
        PrivateKey::Curve(c) => match &c.public_key {
            Some(p) => PublicKeyInfo::from_curve(c.kind, p),
            None => return Err(NO_PUBLIC.to_owned()),
        },
        _ => return Err("the algorithm is not one pemkit can name a public key for".to_owned()),
    };
    r.map_err(|e| e.to_string())
}

/// The SPKI DER of a key block; `Ok(None)` for a block that is not a key.
fn spki_der(label: Label, data: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let info = match label {
        Label::PublicKey => spki::parse_der(data, Encoding::Der).map_err(|e| e.to_string())?,
        Label::RsaPublicKey => {
            let r = spki::parse_rsa_public(data, Encoding::Der).map_err(|e| e.to_string())?;
            PublicKeyInfo::from_rsa(&r).map_err(|e| e.to_string())?
        }
        Label::PrivateKey => {
            from_private(&key::parse_pkcs8(data, Encoding::Der).map_err(|e| e.to_string())?)?
        }
        Label::RsaPrivateKey => from_private(&PrivateKey::Rsa(
            key::parse_rsa_pkcs1(data, Encoding::Der).map_err(|e| e.to_string())?,
        ))?,
        Label::EcPrivateKey => from_private(&PrivateKey::Ec(
            key::parse_ec_sec1(data, Encoding::Der, None).map_err(|e| e.to_string())?,
        ))?,
        Label::EncryptedPrivateKey => return Err("encrypted: decrypt it first".to_owned()),
        _ => return Ok(None),
    };
    spki::write_der(&info).map(Some).map_err(|e| e.to_string())
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    d.as_bytes().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[derive(Default)]
struct Acc {
    lines: String,
    problems: Vec<String>,
    found: usize,
}

impl Acc {
    fn add(&mut self, n: usize, label: &str, kind: Label, data: &[u8]) {
        match spki_der(kind, data) {
            Ok(Some(der)) => {
                self.found += 1;
                let _ = writeln!(self.lines, "sha256:{}  {n}: {label}", sha256_hex(&der));
            }
            Ok(None) => {}
            Err(why) => self.problems.push(format!("block {n} ({label}): {why}")),
        }
    }
}

pub(crate) fn run(io: &mut Io<'_>, c: &Common) -> Result<(), CliError> {
    let buf = read_input(io, c.file.as_deref(), c.max_input)?;
    let mut acc = Acc::default();
    match parse(buf, Mode::Lenient)? {
        Parsed::Pem(entries) => {
            for (i, e) in entries.iter().enumerate() {
                match e {
                    Entry::Plain { label, data } => {
                        acc.add(i + 1, &shown(label), kind(label), &data.0);
                    }
                    Entry::LegacyEncrypted { label, .. } => acc.problems.push(format!(
                        "block {} ({}): encrypted: decrypt it first",
                        i + 1,
                        shown(label)
                    )),
                    Entry::LegacyBad { label, why } => {
                        acc.problems
                            .push(format!("block {} ({}): {why}", i + 1, shown(label)));
                    }
                }
            }
        }
        Parsed::Der(buf) => match sniff_der(&buf.0) {
            Some(label) => acc.add(1, "(DER)", label, &buf.0),
            None => acc
                .problems
                .push("the DER input is not a recognised key structure".to_owned()),
        },
    }
    io.out_text(&acc.lines)?;
    if acc.found == 0 && acc.problems.is_empty() {
        acc.problems.push("no key block in the input".to_owned());
    }
    let mut problems = acc.problems;
    match problems.pop() {
        None => Ok(()),
        Some(last) => {
            for p in problems {
                io.err_line(&p)
                    .map_err(|_| CliError::usage("cannot write to standard error"))?;
            }
            Err(CliError::rejected(last))
        }
    }
}
