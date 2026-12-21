//! Shared helpers: hex, fixtures, a small DER builder and an encryptor for crafted `EncryptedPrivateKeyInfo`s.
#![allow(dead_code, clippy::pedantic)]

use pemkit_crypt::{Password, Prf, oids, pbkdf2};
use std::path::PathBuf;

pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn pw(s: &str) -> Password {
    Password::from(s)
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A fixture of this package (`tests/data`).
pub fn data(name: &str) -> String {
    std::fs::read_to_string(crate_dir().join("tests/data").join(name)).unwrap()
}

/// A fixture of the pemkit core (`../../tests/data`).
pub fn core_data(name: &str) -> String {
    std::fs::read_to_string(crate_dir().join("../../tests/data").join(name)).unwrap()
}

/// The octets of the first block of `pem`, through pemkit's reader.
pub fn der_of(pem: &str) -> Vec<u8> {
    let mut b = pemkit::pem::parse_one(pem).unwrap();
    std::mem::take(&mut b.data)
}

// ---- a DER builder ----------------------------------------------------------------------------------------

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend([0x81, n as u8]);
    } else if n < 65536 {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    } else {
        out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
pub fn oct(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}
pub fn oid(contents: &[u8]) -> Vec<u8> {
    tlv(0x06, contents)
}
pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}
pub fn int(v: u64) -> Vec<u8> {
    let mut b = v.to_be_bytes().to_vec();
    while b.len() > 1 && b[0] == 0 {
        b.remove(0);
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tlv(0x02, &b)
}

/// `AlgorithmIdentifier { oid, NULL }`.
pub fn alg_null(o: &[u8]) -> Vec<u8> {
    seq(&[&oid(o), &null()])
}

/// How a crafted structure differs from what OpenSSL writes.
pub struct Spec {
    pub scheme: Vec<u8>,
    pub kdf: Vec<u8>,
    pub salt: Vec<u8>,
    pub iterations: Vec<u8>,
    pub key_length: Option<Vec<u8>>,
    pub prf: Option<Vec<u8>>,
    pub cipher: Vec<u8>,
    pub iv_element: Vec<u8>,
    pub trailing_in_pbkdf2: Vec<Vec<u8>>,
}

impl Spec {
    pub fn aes(oid_contents: &[u8], iv: &[u8; 16]) -> Self {
        Self {
            scheme: oids::ID_PBES2.to_vec(),
            kdf: oids::ID_PBKDF2.to_vec(),
            salt: oct(b"0123456789abcdef"),
            iterations: int(1000),
            key_length: None,
            prf: None,
            cipher: oid_contents.to_vec(),
            iv_element: oct(iv),
            trailing_in_pbkdf2: vec![],
        }
    }

    pub fn build(&self, ciphertext: &[u8]) -> Vec<u8> {
        let mut kp: Vec<Vec<u8>> = vec![self.salt.clone(), self.iterations.clone()];
        kp.extend(self.key_length.clone());
        kp.extend(self.prf.clone());
        kp.extend(self.trailing_in_pbkdf2.clone());
        let kp_refs: Vec<&[u8]> = kp.iter().map(Vec::as_slice).collect();
        let kdf = seq(&[&oid(&self.kdf), &seq(&kp_refs)]);
        let enc = seq(&[&oid(&self.cipher), &self.iv_element]);
        let params = seq(&[&kdf, &enc]);
        seq(&[&seq(&[&oid(&self.scheme), &params]), &oct(ciphertext)])
    }
}

/// AES-CBC with PKCS #7 padding, keyed by this package's PBKDF2 (so the structure tests do not depend on OpenSSL).
pub fn encrypt(
    plain: &[u8],
    password: &str,
    salt: &[u8],
    iterations: u32,
    prf: Prf,
    key_len: usize,
    iv: &[u8; 16],
) -> Vec<u8> {
    let key = pbkdf2(prf, &pw(password), salt, iterations, key_len).unwrap();
    let aes = tlskit::aes::Aes::new(key.expose()).unwrap();
    let mut buf = plain.to_vec();
    let pad = 16 - buf.len() % 16;
    buf.extend(std::iter::repeat_n(pad as u8, pad));
    tlskit::cbc::encrypt_in_place(&aes, iv, &mut buf).unwrap();
    buf
}

/// A legacy encrypted PEM block (AES-128-CBC, OpenSSL's derivation) around chosen plaintext.
pub fn legacy_block(label: &str, plain: &[u8], password: &str, iv: &[u8; 16]) -> String {
    let salt: [u8; 8] = iv[..8].try_into().unwrap();
    let key = pemkit_crypt::bytes_to_key(&pw(password), &salt, 16);
    let aes = tlskit::aes::Aes::new(key.expose()).unwrap();
    let mut buf = plain.to_vec();
    let pad = 16 - buf.len() % 16;
    buf.extend(std::iter::repeat_n(pad as u8, pad));
    tlskit::cbc::encrypt_in_place(&aes, iv, &mut buf).unwrap();
    let b64 = pemkit::base64::encode(&buf);
    let mut text = format!(
        "-----BEGIN {label}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{}\n\n",
        to_hex(iv).to_uppercase()
    );
    for chunk in b64.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(chunk).unwrap());
        text.push('\n');
    }
    text.push_str(&format!("-----END {label}-----\n"));
    text
}
