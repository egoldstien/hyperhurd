//! `check`: structural validation, the exit code is the answer.

use crate::args::Common;
use crate::describe::sniff_der;
use crate::input::{Entry, Parsed, kind, parse, shown};
use crate::io::{CliError, Io, read_input};
use pemkit::key::{self, Encoding};
use pemkit::pem::Mode;
use pemkit::spki;
use pemkit::{KeyError, Label};

/// `Ok(())` when the block is a well formed instance of what its label says. Labels without a reader here
/// (certificates and the rest) are opaque octets: only the PEM text was checked.
fn block(label: Label, data: &[u8]) -> Result<(), String> {
    let e = |e: KeyError| e.to_string();
    match label {
        Label::PrivateKey => match key::parse_pkcs8(data, Encoding::Der) {
            Ok(_) => Ok(()),
            Err(KeyError::Encrypted) => {
                Err("an EncryptedPrivateKeyInfo under the PRIVATE KEY label".to_owned())
            }
            Err(x) => Err(e(x)),
        },
        Label::EncryptedPrivateKey => match key::parse_pkcs8(data, Encoding::Der) {
            Err(KeyError::Encrypted) => Ok(()),
            _ => Err("not an EncryptedPrivateKeyInfo".to_owned()),
        },
        Label::RsaPrivateKey => key::parse_rsa_pkcs1(data, Encoding::Der)
            .map(drop)
            .map_err(e),
        Label::EcPrivateKey => key::parse_ec_sec1(data, Encoding::Der, None)
            .map(drop)
            .map_err(e),
        Label::PublicKey => spki::parse_der(data, Encoding::Der).map(drop).map_err(e),
        Label::RsaPublicKey => spki::parse_rsa_public(data, Encoding::Der)
            .map(drop)
            .map_err(e),
        _ => Ok(()),
    }
}

pub(crate) fn run(io: &mut Io<'_>, c: &Common) -> Result<(), CliError> {
    let buf = read_input(io, c.file.as_deref(), c.max_input)?;
    let mut failures = Vec::new();
    match parse(buf, Mode::Strict)? {
        Parsed::Pem(entries) => {
            for (i, entry) in entries.iter().enumerate() {
                let n = i + 1;
                let label = shown(entry.label());
                match entry {
                    Entry::Plain { label: l, data } => {
                        if let Err(why) = block(kind(l), &data.0) {
                            failures.push(format!("block {n} ({label}): {why}"));
                        }
                    }
                    Entry::LegacyEncrypted { .. } => {}
                    Entry::LegacyBad { why, .. } => {
                        failures.push(format!("block {n} ({label}): {why}"));
                    }
                }
            }
        }
        Parsed::Der(buf) => {
            if sniff_der(&buf.0).is_none() {
                failures.push("the DER input is not a recognised key structure".to_owned());
            }
        }
    }
    if failures.is_empty() {
        return Ok(());
    }
    let last = failures.pop().unwrap_or_default();
    for f in failures {
        io.err_line(&f)
            .map_err(|_| CliError::usage("cannot write to standard error"))?;
    }
    Err(CliError::rejected(last))
}
