//! Helpers shared by the CLI tests: drive `run` with byte input, find the core crate's fixtures.

#![allow(dead_code)]

use std::path::PathBuf;

/// The core crate's `tests/data` directory (the extra sits in `extras/x509kit-cli`).
pub fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/data")
}

pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(data_dir().join(name)).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

pub fn fixture_text(name: &str) -> String {
    std::fs::read_to_string(data_dir().join(name))
        .unwrap_or_else(|e| panic!("fixture {name}: {e}"))
        .replace("\r\n", "\n")
}

/// Every `.der` file of the fixture directory and its `real` subdirectory, sorted.
pub fn all_der() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for sub in ["", "real"] {
        let dir = data_dir().join(sub);
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .expect("fixture directory")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "der"))
            .collect();
        names.sort();
        for p in names {
            let label = format!("{sub}/{}", p.file_name().unwrap().to_string_lossy());
            out.push((label, std::fs::read(&p).unwrap()));
        }
    }
    out
}

/// Run the command line with `stdin` as standard input: status, standard output, standard error.
pub fn cli(args: &[&str], stdin: &[u8]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut input = stdin;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = x509kit_cli::run(&args, &mut input, &mut out, &mut err);
    (
        status,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

/// A PEM block of `der` under `label`, 64 columns.
pub fn pem(label: &str, der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, &b)| a | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str("-----END ");
    s.push_str(label);
    s.push_str(
        "-----
",
    );
    s
}

/// True when every character is printable or a newline: no control character reaches the output.
pub fn is_clean(text: &str) -> bool {
    text.chars().all(|c| c == '\n' || !c.is_control())
}

/// A DER length.
pub fn der_len(n: usize) -> Vec<u8> {
    let be = n.to_be_bytes();
    if n < 128 {
        vec![be[7]]
    } else {
        let skip = be.iter().take_while(|&&b| b == 0).count();
        let mut v = vec![0x80 | u8::try_from(8 - skip).unwrap()];
        v.extend(&be[skip..]);
        v
    }
}

/// One DER element.
pub fn wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend(content);
    v
}

/// A CRL with `entries` revoked serials (1 to `entries`), issuer `CN=x`, an Ed25519 signature algorithm and a
/// zero signature: structurally valid, never verified.
pub fn crl_with_entries(entries: usize) -> Vec<u8> {
    let alg = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let issuer = wrap(
        0x30,
        &wrap(
            0x31,
            &wrap(
                0x30,
                &[&[0x06, 0x03, 0x55, 0x04, 0x03][..], &wrap(0x0c, b"x")].concat(),
            ),
        ),
    );
    let time = wrap(0x17, b"261204000000Z");
    let mut list = Vec::new();
    for n in 1..=entries {
        let serial = if n < 128 {
            vec![0x02, 0x01, u8::try_from(n).unwrap()]
        } else {
            vec![
                0x02,
                0x02,
                u8::try_from(n >> 8).unwrap(),
                u8::try_from(n & 255).unwrap(),
            ]
        };
        list.extend(wrap(0x30, &[serial, time.clone()].concat()));
    }
    let mut tbs = vec![0x02, 0x01, 0x01];
    tbs.extend(alg);
    tbs.extend(&issuer);
    tbs.extend(&time);
    if entries > 0 {
        tbs.extend(wrap(0x30, &list));
    }
    let mut body = wrap(0x30, &tbs);
    body.extend(alg);
    body.extend([0x03, 0x41, 0x00]);
    body.extend([0u8; 64]);
    wrap(0x30, &body)
}
