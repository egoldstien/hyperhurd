//! Project Wycheproof (C2SP, Apache-2.0) published vectors against every algorithm `tlskit` implements.
//!
//! The vectors are third-party data transcribed by a script kept outside the repository into
//! `tests/data/wycheproof/*.txt` (provenance: `tests/data/wycheproof/README.md`, how it was run and the decision table for
//! `acceptable` cases: `docs/notes/wycheproof.md`). The parser here uses `std` only. Every assertion message names the
//! source file, the original `tcId`, the flags and the comment, so a failure points back to the JSON case.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::similar_names
)]

mod common;

use std::collections::HashMap;

use common::{digest, unhex};
use tlskit::aead::Aead;
use tlskit::chacha::ChaCha20Poly1305;
use tlskit::ecdsa::{p256 as ecdsa256, p384 as ecdsa384, p521 as ecdsa521};
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};
use tlskit::hash::Hash;
use tlskit::hkdf;
use tlskit::hmac::Hmac;
use tlskit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey, RsaVerifyPolicy};
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha256, Sha384, Sha512};
use tlskit::{p256, p384, p521, x25519};

/// `result` of a Wycheproof case.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    Valid,
    Invalid,
    Acceptable,
}

/// One case with its group parameters; fields are looked up by the names on the file's `@fields` line.
struct Case<'a> {
    file: &'a str,
    tc: &'a str,
    verdict: Verdict,
    flags: &'a str,
    comment: &'a str,
    group: &'a HashMap<String, String>,
    names: &'a [String],
    cols: &'a [&'a str],
}

impl Case<'_> {
    /// Names the case for assertion messages.
    fn id(&self) -> String {
        format!(
            "{} tcId {} [{}] {:?} ({:?})",
            self.file, self.tc, self.flags, self.comment, self.verdict
        )
    }
    fn raw(&self, name: &str) -> &str {
        let i = self
            .names
            .iter()
            .position(|n| n == name)
            .unwrap_or_else(|| panic!("no field {name}"));
        self.cols[i]
    }
    fn hex(&self, name: &str) -> Vec<u8> {
        unhex(self.raw(name))
    }
    fn gnum(&self, name: &str) -> usize {
        self.g(name).parse().unwrap()
    }
    fn g(&self, name: &str) -> &str {
        self.group
            .get(name)
            .unwrap_or_else(|| panic!("no group parameter {name}"))
    }
    fn has_flag(&self, flag: &str) -> bool {
        self.flags.split(',').any(|f| f == flag)
    }
}

/// How many cases of each verdict a file produced, so a test cannot pass by reading an empty or truncated file.
#[derive(Default, Debug, PartialEq, Eq)]
struct Tally {
    valid: usize,
    invalid: usize,
    acceptable: usize,
}

/// Parses one data file (format in `tests/data/wycheproof/README.md`) and calls `f` per case.
fn each_case(text: &str, mut f: impl FnMut(&Case<'_>)) -> Tally {
    let mut file = "";
    let mut names: Vec<String> = Vec::new();
    let mut group: HashMap<String, String> = HashMap::new();
    let mut tally = Tally::default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('@') {
            let (key, value) = rest.split_once(' ').unwrap_or((rest, ""));
            match key {
                "file" => file = value,
                "fields" => names = value.split(' ').map(str::to_owned).collect(),
                "group" => {
                    group = value
                        .split(' ')
                        .filter(|kv| !kv.is_empty())
                        .map(|kv| {
                            let (k, v) = kv.split_once('=').unwrap();
                            (k.to_owned(), v.to_owned())
                        })
                        .collect();
                }
                _ => {}
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            cols.len(),
            3 + names.len() + 1,
            "{file}: malformed line {line:?}"
        );
        let verdict = match cols[1] {
            "valid" => {
                tally.valid += 1;
                Verdict::Valid
            }
            "invalid" => {
                tally.invalid += 1;
                Verdict::Invalid
            }
            "acceptable" => {
                tally.acceptable += 1;
                Verdict::Acceptable
            }
            other => panic!("{file}: unknown result {other}"),
        };
        let c = Case {
            file,
            tc: cols[0],
            verdict,
            flags: cols[2],
            comment: cols[3 + names.len()],
            group: &group,
            names: &names,
            cols: &cols[3..3 + names.len()],
        };
        f(&c);
    }
    tally
}

macro_rules! data {
    ($name:literal) => {
        include_str!(concat!("data/wycheproof/", $name, ".txt"))
    };
}

fn t(valid: usize, invalid: usize, acceptable: usize) -> Tally {
    Tally {
        valid,
        invalid,
        acceptable,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// AES-GCM and ChaCha20-Poly1305

/// Runs one AEAD case. `make` builds the cipher for a key (None when the key size is not implemented).
fn aead_case(c: &Case<'_>, cipher: &dyn Aead, nonce_ok: bool) {
    let id = c.id();
    let (iv, aad, msg, ct, tag) = (
        c.hex("iv"),
        c.hex("aad"),
        c.hex("msg"),
        c.hex("ct"),
        c.hex("tag"),
    );
    if !nonce_ok {
        // Documented decision: only 96-bit nonces and 128-bit tags exist; every other nonce size is refused
        // whatever Wycheproof's verdict (valid cases with other IV sizes are a feature this crate does not have).
        let mut data = ct.clone();
        assert!(
            cipher.open_detached(&iv, &aad, &mut data, &tag).is_err(),
            "{id}: open accepted a {}-octet nonce",
            iv.len()
        );
        assert_eq!(data, ct, "{id}: refused open modified the buffer");
        let mut data = msg.clone();
        let mut out = [0u8; 16];
        assert!(
            cipher
                .seal_detached(&iv, &aad, &mut data, &mut out)
                .is_err(),
            "{id}: seal accepted a {}-octet nonce",
            iv.len()
        );
        assert_eq!(data, msg, "{id}: refused seal modified the buffer");
        return;
    }
    assert_eq!(tag.len(), 16, "{id}");
    let mut data = ct.clone();
    let opened = cipher.open_detached(&iv, &aad, &mut data, &tag);
    match c.verdict {
        Verdict::Valid => {
            opened.unwrap_or_else(|e| panic!("{id}: valid case refused: {e:?}"));
            assert_eq!(data, msg, "{id}: wrong plaintext");
            let mut sealed = msg.clone();
            let mut out = [0u8; 16];
            cipher
                .seal_detached(&iv, &aad, &mut sealed, &mut out)
                .unwrap();
            assert_eq!(sealed, ct, "{id}: wrong ciphertext");
            assert_eq!(out.as_slice(), tag.as_slice(), "{id}: wrong tag");
        }
        Verdict::Invalid => {
            assert!(opened.is_err(), "{id}: invalid case accepted");
            assert_eq!(data, ct, "{id}: failed open released or changed data");
        }
        Verdict::Acceptable => panic!("{id}: no acceptable cases are expected in AEAD files"),
    }
}

#[test]
fn aes_gcm() {
    let mut skipped_192 = 0;
    let tally = each_case(data!("aes_gcm_test"), |c| {
        let key = c.hex("key");
        let nonce_ok = c.gnum("iv_size") == 96 && c.gnum("tag_size") == 128;
        match key.len() {
            16 => aead_case(c, &Aes128Gcm::new(&key).unwrap(), nonce_ok),
            32 => aead_case(c, &Aes256Gcm::new(&key).unwrap(), nonce_ok),
            24 => {
                // AES-192 is not implemented for GCM (documented in docs/notes/wycheproof.md).
                assert!(Aes128Gcm::new(&key).is_err() && Aes256Gcm::new(&key).is_err());
                skipped_192 += 1;
            }
            n => panic!("{}: key of {n} octets", c.id()),
        }
    });
    assert_eq!(
        tally,
        t(193, 87, 0),
        "converted cases (thinned, see the file header)"
    );
    assert!(skipped_192 > 50, "AES-192 groups were not seen");
}

#[test]
fn chacha20_poly1305() {
    let tally = each_case(data!("chacha20_poly1305_test"), |c| {
        let key = c.hex("key");
        let nonce_ok = c.gnum("iv_size") == 96 && c.gnum("tag_size") == 128;
        aead_case(c, &ChaCha20Poly1305::new(&key).unwrap(), nonce_ok);
    });
    assert_eq!(
        tally,
        t(214, 69, 0),
        "converted cases (thinned, see the file header)"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// HMAC and HKDF

fn hmac_file<H: Hash>(text: &str, want: Tally) {
    let tally = each_case(text, |c| {
        let (key, msg, tag) = (c.hex("key"), c.hex("msg"), c.hex("tag"));
        let tag_len = c.gnum("tag_size") / 8;
        assert_eq!(tag.len(), tag_len, "{}", c.id());
        let full = Hmac::<H>::mac(&key, &msg);
        // Truncated tags (tagSize below the hash length) are compared on the leading octets.
        let equal = full.as_bytes()[..tag_len] == tag[..];
        match c.verdict {
            Verdict::Valid => assert!(equal, "{}: wrong tag", c.id()),
            Verdict::Invalid => assert!(!equal, "{}: invalid tag matched", c.id()),
            Verdict::Acceptable => panic!("{}: unexpected acceptable", c.id()),
        }
        if tag_len == H::OUTPUT_LEN {
            let mut m = Hmac::<H>::new(&key);
            m.update(&msg);
            assert_eq!(
                m.verify(&tag),
                c.verdict == Verdict::Valid,
                "{}: verify",
                c.id()
            );
        }
    });
    assert_eq!(tally, want);
}

#[test]
fn hmac() {
    hmac_file::<Sha1>(data!("hmac_sha1_test"), t(66, 104, 0));
    hmac_file::<Sha256>(data!("hmac_sha256_test"), t(66, 108, 0));
    hmac_file::<Sha384>(data!("hmac_sha384_test"), t(66, 108, 0));
    hmac_file::<Sha512>(data!("hmac_sha512_test"), t(66, 108, 0));
}

fn hkdf_file<H: Hash>(text: &str, want: Tally) {
    let tally = each_case(text, |c| {
        let (ikm, salt, info, okm) = (c.hex("ikm"), c.hex("salt"), c.hex("info"), c.hex("okm"));
        let size: usize = c.raw("size").parse().unwrap();
        let prk = hkdf::extract::<H>(&salt, &ikm);
        let mut out = vec![0u8; size];
        let r = hkdf::expand::<H>(prk.as_bytes(), &info, &mut out);
        match c.verdict {
            Verdict::Valid => {
                r.unwrap_or_else(|e| panic!("{}: refused: {e:?}", c.id()));
                assert_eq!(out, okm, "{}: wrong output", c.id());
            }
            Verdict::Invalid => {
                // Only SizeTooLarge cases are invalid: more than 255 hash lengths must be refused.
                assert!(
                    c.has_flag("SizeTooLarge") && size > 255 * H::OUTPUT_LEN,
                    "{}",
                    c.id()
                );
                assert!(r.is_err(), "{}: oversized output accepted", c.id());
            }
            Verdict::Acceptable => panic!("{}: unexpected acceptable", c.id()),
        }
    });
    assert_eq!(tally, want);
}

#[test]
fn hkdf() {
    hkdf_file::<Sha1>(data!("hkdf_sha1_test"), t(81, 3, 0));
    hkdf_file::<Sha256>(data!("hkdf_sha256_test"), t(83, 3, 0));
    hkdf_file::<Sha384>(data!("hkdf_sha384_test"), t(77, 3, 0));
    hkdf_file::<Sha512>(data!("hkdf_sha512_test"), t(77, 3, 0));
}

// ---------------------------------------------------------------------------------------------------------------
// X25519 and ECDH

#[test]
fn x25519_cases() {
    let tally = each_case(data!("x25519_test"), |c| {
        let id = c.id();
        let public: [u8; 32] = c.hex("public").try_into().unwrap();
        let private: [u8; 32] = c.hex("private").try_into().unwrap();
        let shared = c.hex("shared");
        let zero = shared.iter().all(|&b| b == 0);
        // The raw function is RFC 7748's: low-order and non-canonical u values give the reference answer.
        assert_eq!(
            x25519::x25519(&private, &public).as_slice(),
            &shared[..],
            "{id}: raw function"
        );
        let dh = x25519::diffie_hellman(&x25519::SecretKey::from_random_octets(private), &public);
        match c.verdict {
            Verdict::Valid => {
                assert!(!zero, "{id}");
                assert_eq!(
                    dh.expect("valid case refused").as_bytes().as_slice(),
                    &shared[..],
                    "{id}"
                );
            }
            Verdict::Acceptable => {
                // Documented decision: key agreement is refused exactly when the shared secret is all zero (low
                // order input, RFC 7748 6.1 and TLS 1.3); every other acceptable case (twist points,
                // non-canonical u) returns the reference value.
                if zero {
                    assert!(dh.is_err(), "{id}: all-zero shared secret not refused");
                } else {
                    assert_eq!(
                        dh.expect("refused").as_bytes().as_slice(),
                        &shared[..],
                        "{id}"
                    );
                }
            }
            Verdict::Invalid => panic!("{id}: unexpected invalid"),
        }
    });
    assert_eq!(tally.invalid, 0);
    assert!(tally.valid > 100 && tally.acceptable > 100, "{tally:?}");
}

/// Left-pads a big-endian integer, stripping redundant leading zero octets first.
fn pad_be(mut v: Vec<u8>, len: usize) -> Vec<u8> {
    while v.len() > len && v[0] == 0 {
        v.remove(0);
    }
    assert!(v.len() <= len, "integer wider than {len} octets");
    let mut out = vec![0u8; len - v.len()];
    out.extend(v);
    out
}

macro_rules! ecdh_file {
    ($curve:ident, $file:literal, $want:expr) => {{
        let tally = each_case(data!($file), |c| {
            let id = c.id();
            let (public, shared) = (c.hex("public"), c.hex("shared"));
            let private = pad_be(c.hex("private"), $curve::SCALAR_LEN);
            let sk = $curve::SecretKey::from_bytes(&private)
                .unwrap_or_else(|e| panic!("{id}: private key refused: {e:?}"));
            let peer = $curve::PublicKey::from_sec1_uncompressed(&public);
            match c.verdict {
                Verdict::Valid => {
                    let peer = peer.unwrap_or_else(|e| panic!("{id}: valid point refused: {e:?}"));
                    let s = $curve::ecdh(&sk, &peer).unwrap();
                    assert_eq!(s.as_bytes().as_slice(), &shared[..], "{id}");
                }
                Verdict::Invalid => assert!(peer.is_err(), "{id}: invalid point accepted"),
                Verdict::Acceptable => {
                    // Documented decision: only the uncompressed SEC1 form is accepted, so the one
                    // acceptable case (a compressed public point) is refused.
                    assert!(public[0] == 2 || public[0] == 3, "{id}");
                    assert!(peer.is_err(), "{id}: compressed point accepted");
                }
            }
        });
        assert_eq!(tally, $want);
    }};
}

#[test]
fn ecdh_p256() {
    ecdh_file!(p256, "ecdh_secp256r1_ecpoint_test", t(133, 24, 1));
}
#[test]
fn ecdh_p384() {
    ecdh_file!(p384, "ecdh_secp384r1_ecpoint_test", t(276, 18, 1));
}
#[test]
fn ecdh_p521() {
    ecdh_file!(p521, "ecdh_secp521r1_ecpoint_test", t(229, 28, 1));
}

// ---------------------------------------------------------------------------------------------------------------
// ECDSA verification

fn sha_digest(name: &str, msg: &[u8]) -> Vec<u8> {
    digest(
        match name {
            "SHA-1" => HashAlg::Sha1,
            "SHA-256" => HashAlg::Sha256,
            "SHA-384" => HashAlg::Sha384,
            "SHA-512" => HashAlg::Sha512,
            other => panic!("unsupported hash {other}"),
        },
        msg,
    )
}

macro_rules! ecdsa_file {
    ($curve:ident, $ecdsa:ident, $file:literal, $der:expr, $want:expr) => {{
        let tally = each_case(data!($file), |c| {
            let id = c.id();
            let mut point = vec![4u8];
            point.extend(pad_be(unhex(c.g("wx")), $curve::SCALAR_LEN));
            point.extend(pad_be(unhex(c.g("wy")), $curve::SCALAR_LEN));
            let key = $curve::PublicKey::from_sec1_uncompressed(&point)
                .unwrap_or_else(|e| panic!("{id}: group key refused: {e:?}"));
            let d = sha_digest(c.g("sha"), &c.hex("msg"));
            let sig = c.hex("sig");
            let r = if $der {
                $ecdsa::verify_der(&key, &d, &sig)
            } else {
                $ecdsa::verify(&key, &d, &sig)
            };
            match c.verdict {
                Verdict::Valid => {
                    r.unwrap_or_else(|e| panic!("{id}: valid signature refused: {e:?}"))
                }
                Verdict::Invalid => assert!(r.is_err(), "{id}: invalid signature accepted"),
                Verdict::Acceptable => panic!("{id}: unexpected acceptable"),
            }
        });
        assert_eq!(tally, $want);
    }};
}

#[test]
fn ecdsa_p256_sha256_der() {
    ecdsa_file!(
        p256,
        ecdsa256,
        "ecdsa_secp256r1_sha256_test",
        true,
        t(132, 176, 0)
    );
}
#[test]
fn ecdsa_p256_sha256_p1363() {
    ecdsa_file!(
        p256,
        ecdsa256,
        "ecdsa_secp256r1_sha256_p1363_test",
        false,
        t(125, 82, 0)
    );
}
#[test]
fn ecdsa_p256_sha512_der() {
    ecdsa_file!(
        p256,
        ecdsa256,
        "ecdsa_secp256r1_sha512_test",
        true,
        t(188, 80, 0)
    );
}
#[test]
fn ecdsa_p384_sha256_der() {
    ecdsa_file!(
        p384,
        ecdsa384,
        "ecdsa_secp384r1_sha256_test",
        true,
        t(110, 80, 0)
    );
}
#[test]
fn ecdsa_p384_sha384_der() {
    ecdsa_file!(
        p384,
        ecdsa384,
        "ecdsa_secp384r1_sha384_test",
        true,
        t(155, 176, 0)
    );
}
#[test]
fn ecdsa_p384_sha384_p1363() {
    ecdsa_file!(
        p384,
        ecdsa384,
        "ecdsa_secp384r1_sha384_p1363_test",
        false,
        t(149, 80, 0)
    );
}
#[test]
fn ecdsa_p521_sha512_der() {
    ecdsa_file!(
        p521,
        ecdsa521,
        "ecdsa_secp521r1_sha512_test",
        true,
        t(191, 175, 0)
    );
}
#[test]
fn ecdsa_p521_sha512_p1363() {
    ecdsa_file!(
        p521,
        ecdsa521,
        "ecdsa_secp521r1_sha512_p1363_test",
        false,
        t(185, 80, 0)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// RSA

fn hash_alg(name: &str) -> HashAlg {
    match name {
        "SHA-1" => HashAlg::Sha1,
        "SHA-256" => HashAlg::Sha256,
        "SHA-384" => HashAlg::Sha384,
        "SHA-512" => HashAlg::Sha512,
        other => panic!("unsupported hash {other}"),
    }
}

fn rsa_key(c: &Case<'_>) -> RsaPublicKey {
    RsaPublicKey::from_be_bytes(&unhex(c.g("n")), &unhex(c.g("e")))
        .unwrap_or_else(|e| panic!("{}: key refused: {e:?}", c.id()))
}

macro_rules! rsa_pkcs1_file {
    ($file:literal, $want:expr) => {
        {
            let tally = each_case(data!($file), |c| {
                let id = c.id();
                let alg = hash_alg(c.g("sha"));
                let d = digest(alg, &c.hex("msg"));
                let r = rsa_key(c).verify_pkcs1_v15(alg, &d, &c.hex("sig"));
                match c.verdict {
                    Verdict::Valid => {
                        r.unwrap_or_else(|e| panic!("{id}: valid signature refused: {e:?}"))
                    }
                    // Documented decision: the AlgorithmIdentifier parameters must be the explicit NULL, so
                    // the one acceptable case (MissingNull) is refused.
                    Verdict::Acceptable => {
                        assert!(c.has_flag("MissingNull"), "{id}");
                        assert!(
                            r.is_err(),
                            "{id}: signature without NULL parameters accepted"
                        );
                    }
                    Verdict::Invalid => assert!(r.is_err(), "{id}: invalid signature accepted"),
                }
            });
            assert_eq!(tally, $want);
        }
    };
}

/// The same files under the opt-in `RsaVerifyPolicy::AcceptMissingNullParameters` (RFC 5246 section 4.7): the one
/// `acceptable` case (`MissingNull`) now verifies; every `valid` case still does and every `invalid` case is still
/// refused. The default mode is the macro above (the acceptable case refused).
macro_rules! rsa_pkcs1_file_accepting_missing_null {
    ($file:literal, $want:expr) => {{
        let tally = each_case(data!($file), |c| {
            let id = c.id();
            let alg = hash_alg(c.g("sha"));
            let d = digest(alg, &c.hex("msg"));
            let r = rsa_key(c).verify_pkcs1_v15_with_policy(
                alg,
                &d,
                &c.hex("sig"),
                RsaVerifyPolicy::AcceptMissingNullParameters,
            );
            match c.verdict {
                Verdict::Valid => {
                    r.unwrap_or_else(|e| panic!("{id}: valid signature refused: {e:?}"))
                }
                Verdict::Acceptable => {
                    assert!(c.has_flag("MissingNull"), "{id}");
                    r.unwrap_or_else(|e| {
                        panic!("{id}: MissingNull refused under the opt-in: {e:?}")
                    });
                }
                Verdict::Invalid => assert!(r.is_err(), "{id}: invalid signature accepted"),
            }
        });
        assert_eq!(tally, $want);
    }};
}

#[test]
fn rsa_pkcs1_2048_sha256_accepting_missing_null() {
    rsa_pkcs1_file_accepting_missing_null!("rsa_signature_2048_sha256_test", t(9, 249, 1));
}
#[test]
fn rsa_pkcs1_3072_sha384_accepting_missing_null() {
    rsa_pkcs1_file_accepting_missing_null!("rsa_signature_3072_sha384_test", t(7, 135, 1));
}
#[test]
fn rsa_pkcs1_4096_sha512_accepting_missing_null() {
    rsa_pkcs1_file_accepting_missing_null!("rsa_signature_4096_sha512_test", t(7, 96, 1));
}

#[test]
fn rsa_pkcs1_2048_sha256() {
    rsa_pkcs1_file!("rsa_signature_2048_sha256_test", t(9, 249, 1));
}
#[test]
fn rsa_pkcs1_3072_sha384() {
    rsa_pkcs1_file!("rsa_signature_3072_sha384_test", t(7, 135, 1));
}
#[test]
fn rsa_pkcs1_4096_sha512() {
    rsa_pkcs1_file!("rsa_signature_4096_sha512_test", t(7, 96, 1));
}

struct Hasher;

impl tlskit::rsa::RsaHasher for Hasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        digest(alg, &parts.concat())
    }
}

macro_rules! rsa_pss_file {
    ($file:literal, $want:expr) => {{
        let tally = each_case(data!($file), |c| {
            let id = c.id();
            let (alg, mgf) = (hash_alg(c.g("sha")), hash_alg(c.g("mgf_sha")));
            let d = digest(alg, &c.hex("msg"));
            let r = rsa_key(c).verify_pss(&Hasher, alg, mgf, c.gnum("slen"), &d, &c.hex("sig"));
            match c.verdict {
                Verdict::Valid => {
                    r.unwrap_or_else(|e| panic!("{id}: valid signature refused: {e:?}"))
                }
                Verdict::Invalid => assert!(r.is_err(), "{id}: invalid signature accepted"),
                Verdict::Acceptable => panic!("{id}: unexpected acceptable"),
            }
        });
        assert_eq!(tally, $want);
    }};
}

#[test]
fn rsa_pss_2048_sha1() {
    rsa_pss_file!("rsa_pss_2048_sha1_mgf1_20_test", t(26, 46, 0));
}
#[test]
fn rsa_pss_2048_sha256_salt0() {
    rsa_pss_file!("rsa_pss_2048_sha256_mgf1_0_test", t(34, 42, 0));
}
#[test]
fn rsa_pss_2048_sha256() {
    rsa_pss_file!("rsa_pss_2048_sha256_mgf1_32_test", t(36, 45, 0));
}
#[test]
fn rsa_pss_2048_sha256_mgf1_sha1() {
    rsa_pss_file!("rsa_pss_2048_sha256_mgf1sha1_20_test", t(36, 45, 0));
}
#[test]
fn rsa_pss_2048_sha384() {
    rsa_pss_file!("rsa_pss_2048_sha384_mgf1_48_test", t(52, 46, 0));
}
#[test]
fn rsa_pss_3072_sha256() {
    rsa_pss_file!("rsa_pss_3072_sha256_mgf1_32_test", t(26, 16, 0));
}
#[test]
fn rsa_pss_4096_sha512() {
    rsa_pss_file!("rsa_pss_4096_sha512_mgf1_64_test", t(49, 17, 0));
}
#[test]
fn rsa_pss_misc_parameters() {
    rsa_pss_file!("rsa_pss_misc_test", t(96, 0, 0));
}

#[test]
fn rsaes_pkcs1_v1_5_decrypt() {
    let tally = each_case(data!("rsa_pkcs1_2048_test"), |c| {
        let id = c.id();
        let key =
            RsaPrivateKey::from_be_bytes(&unhex(c.g("n")), &unhex(c.g("e")), &unhex(c.g("d")))
                .unwrap_or_else(|e| panic!("{id}: key refused: {e:?}"));
        let (msg, ct) = (c.hex("msg"), c.hex("ct"));
        let r = key.decrypt_pkcs1_v15(&ct);
        let fallback = vec![0xa5u8; msg.len().max(16)];
        match c.verdict {
            Verdict::Valid => {
                assert_eq!(
                    r.unwrap_or_else(|e| panic!("{id}: refused: {e:?}")),
                    msg,
                    "{id}"
                );
                // The fixed-length form returns the message when the length is the expected one.
                let fb = vec![0xa5u8; msg.len()];
                assert_eq!(
                    key.decrypt_pkcs1_v15_fixed(&ct, &fb),
                    msg,
                    "{id}: fixed form"
                );
            }
            Verdict::Invalid => {
                assert!(r.is_err(), "{id}: invalid ciphertext accepted");
                assert_eq!(
                    key.decrypt_pkcs1_v15_fixed(&ct, &fallback),
                    fallback,
                    "{id}: fixed form"
                );
            }
            Verdict::Acceptable => panic!("{id}: unexpected acceptable"),
        }
    });
    assert_eq!(tally, t(42, 25, 0));
}
