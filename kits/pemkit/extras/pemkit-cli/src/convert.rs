//! `convert`: PEM to DER, DER to PEM, any private key to PKCS #8.

use crate::args::{ConvertOpts, To};
use crate::describe::sniff_der;
use crate::input::{Entry, Parsed, kind, parse, shown};
use crate::io::{Buf, CliError, Io, read_input, write_output};
use pemkit::key::{self, Encoding};
use pemkit::pem::{self, Mode};
use pemkit::zeroize::Secret;
use pemkit::{KeyError, Label, PrivateKey, write};

struct Item {
    label: Option<String>,
    data: Buf,
}

fn key_err(e: KeyError) -> CliError {
    CliError::rejected(format!("the key is refused: {e}"))
}

fn secret_label(l: Option<&str>) -> bool {
    // An unlabelled DER input that could not be recognised may be anything: treated as secret.
    l.is_none_or(|l| kind(l).is_private())
}

pub(crate) fn run(io: &mut Io<'_>, o: &ConvertOpts) -> Result<(), CliError> {
    let buf = read_input(io, o.common.file.as_deref(), o.common.max_input)?;
    let from_der = matches!(parse_kind(&buf), Input::Der);
    if o.label.is_some() && !from_der {
        return Err(CliError::usage("--label applies to DER input only"));
    }
    let items: Vec<Item> = match parse(buf, Mode::Lenient)? {
        Parsed::Pem(entries) => entries
            .into_iter()
            .map(|e| match e {
                Entry::Plain { label, data } => Ok(Item {
                    label: Some(label),
                    data,
                }),
                _ => Err(CliError::rejected(
                    "the input holds a legacy encrypted block: use `pemkit decrypt`",
                )),
            })
            .collect::<Result<_, _>>()?,
        Parsed::Der(data) => {
            let label = o
                .label
                .clone()
                .or_else(|| sniff_der(&data.0).and_then(|l| l.as_str().map(str::to_owned)));
            vec![Item { label, data }]
        }
    };
    let pick = |items: &[Item]| -> Result<usize, CliError> {
        match o.index {
            Some(n) if n <= items.len() => Ok(n - 1),
            Some(_) => Err(CliError::rejected(format!(
                "the input has only {} block(s)",
                items.len()
            ))),
            None if items.len() == 1 => Ok(0),
            None => Err(CliError::rejected(format!(
                "the input has {} blocks: choose one with --index N",
                items.len()
            ))),
        }
    };
    match o.to {
        To::Der => {
            let it = &items[pick(&items)?];
            let secret = secret_label(it.label.as_deref());
            write_output(io, o.output.as_deref(), secret, true, &it.data.0)
        }
        To::Pem => {
            let chosen: Vec<&Item> = match o.index {
                Some(_) => vec![&items[pick(&items)?]],
                None => items.iter().collect(),
            };
            let mut secret = false;
            let mut bytes = Vec::new();
            for it in chosen {
                let Some(label) = it.label.as_deref() else {
                    return Err(CliError::rejected(
                        "the DER structure is not recognised: name its PEM label with --label",
                    ));
                };
                secret |= kind(label).is_private();
                let t = pem::encode(label, &it.data.0)
                    .map_err(|e| CliError::rejected(format!("PEM: {e}")))?;
                bytes.extend_from_slice(t.as_bytes());
            }
            let text = Secret::new(bytes);
            write_output(io, o.output.as_deref(), secret, false, text.expose())
        }
        To::Pkcs8 => {
            let it = &items[pick(&items)?];
            let key = load_private(it)?;
            let pem_text = write::pkcs8_pem(&key).map_err(key_err)?;
            let text = Secret::new(pem_text.into_bytes());
            write_output(io, o.output.as_deref(), true, false, text.expose())
        }
    }
}

enum Input {
    Pem,
    Der,
}

fn parse_kind(buf: &Buf) -> Input {
    if buf.0.windows(11).any(|w| w == b"-----BEGIN ") {
        Input::Pem
    } else {
        Input::Der
    }
}

fn load_private(it: &Item) -> Result<PrivateKey, CliError> {
    let label = it.label.as_deref().map_or(Label::Other, kind);
    let d = &it.data.0;
    match label {
        Label::PrivateKey => key::parse_pkcs8(d, Encoding::Der).map_err(|e| match e {
            KeyError::Encrypted => CliError::rejected("the key is encrypted: use `pemkit decrypt`"),
            e => key_err(e),
        }),
        Label::RsaPrivateKey => key::parse_rsa_pkcs1(d, Encoding::Der)
            .map(PrivateKey::Rsa)
            .map_err(key_err),
        Label::EcPrivateKey => key::parse_ec_sec1(d, Encoding::Der, None)
            .map(PrivateKey::Ec)
            .map_err(key_err),
        Label::EncryptedPrivateKey => Err(CliError::rejected(
            "the key is encrypted: use `pemkit decrypt`",
        )),
        _ => Err(CliError::rejected(match &it.label {
            Some(l) => format!("block ({}) is not a private key", shown(l)),
            None => "the input is not a private key".to_owned(),
        })),
    }
}
