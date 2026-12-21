//! `decrypt`: an encrypted private key to an unencrypted PKCS #8 PEM, through `pemkit-crypt`.

use crate::args::{DecryptOpts, PwSource};
use crate::io::{Buf, CliError, Io, read_capped, read_input, write_output};
use pemkit::key::{self, Options as KeyOptions};
use pemkit::pem::Mode;
use pemkit::zeroize::Secret;
use pemkit::{KeyError, write};
use pemkit_crypt::{CryptError, Options, Password, load_pem};

/// Longest password accepted from a file or from standard input.
const MAX_PASSWORD: u64 = 4096;

fn password(io: &mut Io<'_>, src: &PwSource) -> Result<Password, CliError> {
    let raw: Buf = match src {
        PwSource::Env(name) => {
            let v = std::env::var_os(name).ok_or_else(|| {
                CliError::usage("the environment variable named by --password-env is not set")
            })?;
            Buf(v.into_encoded_bytes())
        }
        PwSource::File(path) => {
            let mut f = std::fs::File::open(path).map_err(|e| {
                CliError::usage(format!("cannot open the password file: {}", e.kind()))
            })?;
            read_capped(&mut f, MAX_PASSWORD, 0).map_err(|_| {
                CliError::usage("the password file is unreadable or longer than 4096 octets")
            })?
        }
        PwSource::Stdin => {
            // One line, read octet by octet so that nothing past it is consumed.
            let mut b = Buf(Vec::new());
            let mut one = [0u8; 1];
            loop {
                match io.stdin.read(&mut one) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if one[0] == b'\n' => break,
                    Ok(_) => b.0.push(one[0]),
                }
                if b.0.len() as u64 > MAX_PASSWORD {
                    return Err(CliError::usage("the password is longer than 4096 octets"));
                }
            }
            b
        }
    };
    let mut raw = raw;
    // One trailing line end is not part of a password typed or written into a file.
    if raw.0.last() == Some(&b'\n') {
        raw.0.pop();
    }
    if raw.0.last() == Some(&b'\r') {
        raw.0.pop();
    }
    if raw.0.is_empty() {
        return Err(CliError::usage("the password is empty"));
    }
    if std::str::from_utf8(&raw.0).is_err() {
        return Err(CliError::usage("the password is not valid UTF-8"));
    }
    Ok(Password::new(&raw.0))
}

pub(crate) fn run(io: &mut Io<'_>, o: &DecryptOpts) -> Result<(), CliError> {
    // The password first (standard input may be its source), then the key.
    let pw = password(io, &o.source)?;
    let buf = read_input(io, o.common.file.as_deref(), o.common.max_input)?;
    let text = std::str::from_utf8(&buf.0)
        .map_err(|_| CliError::rejected("decrypt reads PEM text, and the input is not text"))?;
    // Is the first key encrypted at all? A plain key is not touched.
    let probe = KeyOptions {
        pem: Mode::Lenient,
        ..KeyOptions::default()
    };
    match key::parse_pem(text, probe) {
        Err(KeyError::Encrypted) => {}
        Ok(_) => {
            return Err(CliError::rejected(
                "the first key in the input is not encrypted; nothing to decrypt",
            ));
        }
        Err(e) => return Err(CliError::rejected(format!("no readable key: {e}"))),
    }
    let mut opts = Options::default();
    if let Some(n) = o.max_iterations {
        opts.max_iterations = n;
    }
    let key = load_pem(text, &pw, &opts).map_err(|e| match e {
        CryptError::WrongPassword => CliError::rejected("wrong password, or the data is damaged"),
        e => CliError::rejected(format!("cannot decrypt: {e}")),
    })?;
    let pem = write::pkcs8_pem(&key)
        .map_err(|e| CliError::rejected(format!("the decrypted key is refused: {e}")))?;
    let out = Secret::new(pem.into_bytes());
    write_output(io, Some(&o.output), true, false, out.expose())
}
