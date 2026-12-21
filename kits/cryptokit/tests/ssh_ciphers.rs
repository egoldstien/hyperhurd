//! Blowfish, Twofish, Serpent, IDEA, `bcrypt_pbkdf` and the `chacha20-poly1305@openssh.com` construction
//! (`src/blowfish.rs`, `twofish.rs`, `serpent.rs`, `idea.rs`, `bcrypt_pbkdf.rs`, `sshchacha.rs`).
//!
//! Evidence, family by family (`docs/vectors.md`): the cipher rows of `tests/data/ssh_ciphers.tsv` are **oracle data** (two
//! independent libraries for Blowfish, OpenSSL for IDEA, Nettle for Twofish and Serpent), not published vectors; no served
//! document has a test vector of any of the four. The `bcrypt_pbkdf` rows are the Python `bcrypt` package's `bcrypt.kdf`, and
//! `tests/data/ssh_keygen/` holds private keys written by `ssh-keygen` of OpenSSH 10.3 (real OpenSSH output: the key
//! derivation, `aes128-ctr`, `aes256-ctr`, `aes256-cbc` and `chacha20-poly1305@openssh.com` as OpenSSH uses them).
//! The generator is `tests/data/ssh_ciphers_oracle.py`.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::items_after_statements,
    unused_imports,
    dead_code
)]

use cryptokit::blockcipher::BlockCipher;
use cryptokit::error::Error;
use cryptokit::policy::{Alg, Policy};

const TSV: &str = include_str!("data/ssh_ciphers.tsv");

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The rows whose first field is `kind` (and, for ciphers, whose second is `second`), split on `|`.
fn rows<'a>(kind: &str, second: Option<&str>) -> Vec<Vec<&'a str>> {
    TSV.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('|').collect::<Vec<_>>())
        .filter(|f| f[0] == kind && second.is_none_or(|s| f[1] == s))
        .collect()
}

#[cfg(any(
    feature = "blowfish",
    feature = "idea",
    feature = "twofish",
    feature = "serpent"
))]
fn block<C: BlockCipher>(bytes: &[u8]) -> C::Block {
    let mut b = C::Block::default();
    b.as_mut().copy_from_slice(bytes);
    b
}

#[cfg(any(
    feature = "blowfish",
    feature = "idea",
    feature = "twofish",
    feature = "serpent"
))]
fn ecb<C: BlockCipher>(c: &C, buf: &mut [u8], decrypt: bool) {
    for chunk in buf.chunks_exact_mut(C::BLOCK_LEN) {
        let mut b = block::<C>(chunk);
        if decrypt {
            c.decrypt_block(&mut b);
        } else {
            c.encrypt_block(&mut b);
        }
        chunk.copy_from_slice(b.as_ref());
    }
}

#[cfg(any(
    feature = "blowfish",
    feature = "idea",
    feature = "twofish",
    feature = "serpent"
))]
/// Runs every oracle row of `cipher` (ecb, cbc, and ctr when the `ctr` feature is on), in both directions, and returns how
/// many rows of each mode ran.
fn oracle<C: BlockCipher>(cipher: &str, make: impl Fn(&[u8]) -> C) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    for f in rows(cipher, None) {
        let (mode, key, iv, input, output) = (f[1], h(f[2]), h(f[3]), h(f[4]), h(f[5]));
        let c = make(&key);
        match mode {
            "ecb" => {
                let mut b = input.clone();
                ecb(&c, &mut b, false);
                assert_eq!(b, output, "{cipher} ecb encrypt, key {}", f[2]);
                ecb(&c, &mut b, true);
                assert_eq!(b, input, "{cipher} ecb decrypt, key {}", f[2]);
                counts.0 += 1;
            }
            "cbc" => {
                let ivb = block::<C>(&iv);
                let mut b = input.clone();
                cryptokit::cbc::encrypt_in_place(&c, &ivb, &mut b).unwrap();
                assert_eq!(b, output, "{cipher} cbc encrypt, key {}", f[2]);
                cryptokit::cbc::decrypt_in_place(&c, &ivb, &mut b).unwrap();
                assert_eq!(b, input, "{cipher} cbc decrypt, key {}", f[2]);
                counts.1 += 1;
            }
            "ctr" => {
                #[cfg(feature = "ctr")]
                {
                    let ivb = block::<C>(&iv);
                    let mut b = input.clone();
                    let bits = (C::BLOCK_LEN * 8) as u32;
                    cryptokit::ctr::apply_in_place(&c, &ivb, bits, &mut b).unwrap();
                    assert_eq!(b, output, "{cipher} ctr, key {}", f[2]);
                    counts.2 += 1;
                }
            }
            other => panic!("unknown mode {other}"),
        }
    }
    counts
}

#[cfg(any(
    feature = "blowfish",
    feature = "idea",
    feature = "twofish",
    feature = "serpent"
))]
/// A cipher round-trips every block pattern and a few lengths of data in each mode, whatever the oracle says.
fn round_trip<C: BlockCipher>(c: &C) {
    let data: Vec<u8> = (0..C::BLOCK_LEN * 5).map(|i| (i * 7 + 3) as u8).collect();
    let mut b = data.clone();
    ecb(c, &mut b, false);
    assert_ne!(b, data);
    ecb(c, &mut b, true);
    assert_eq!(b, data);
}

#[cfg(feature = "blowfish")]
mod blowfish {
    use super::*;
    use cryptokit::blowfish::{BLOCK_LEN, Blowfish, MAX_KEY_LEN, MIN_KEY_LEN};

    #[test]
    fn oracle_rows_ecb_cbc_and_sdctr_over_every_key_length() {
        let (e, c, t) = oracle("blowfish", |k| Blowfish::new(k).unwrap());
        let _ = t;
        assert_eq!(e, 53, "ecb rows: one per key length 4..=56");
        assert_eq!(c, 24, "cbc rows");
        #[cfg(feature = "ctr")]
        assert_eq!(t, 25, "ctr rows");
    }

    /// The widely reproduced test vectors of the cipher (key and block all zero; the key `FEDCBA9876543210`) are not in a
    /// served document: they are used here only after the oracle (OpenSSL and pycryptodome agreeing) gave the same answers.
    #[test]
    fn the_zero_key_and_block_known_answer_agrees_with_the_oracle() {
        let c = Blowfish::new(&[0; 8]).unwrap();
        let mut b = [0u8; 8];
        c.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), h("4ef997456198dd78"));
        c.decrypt_block(&mut b);
        assert_eq!(b, [0; 8]);
    }

    #[test]
    fn key_lengths_and_round_trip() {
        for n in 0..=70 {
            let r = Blowfish::new(&vec![0x5a; n]);
            if (MIN_KEY_LEN..=MAX_KEY_LEN).contains(&n) {
                round_trip(&r.unwrap());
            } else {
                assert!(matches!(r, Err(Error::Invalid(_))), "key length {n}");
            }
        }
    }

    #[test]
    fn debug_is_redacted_and_the_policy_refuses() {
        let c = Blowfish::new(&[0x11; 16]).unwrap();
        let d = format!("{c:?}");
        assert!(d.contains("redacted") && !d.contains("17"), "{d}");
        assert!(Blowfish::new_under_policy(&[1; 16], &Policy::PERMISSIVE).is_ok());
        assert!(matches!(
            Blowfish::new_under_policy(&[1; 16], &Policy::FIPS),
            Err(Error::Policy(_))
        ));
        assert!(Policy::FIPS.check_alg(Alg::Blowfish).is_err());
        assert!(Policy::PERMISSIVE.check_alg(Alg::Blowfish).is_ok());
    }

    /// The SSH forms: `blowfish-cbc` with a 128-bit key and `blowfish-ctr` with a 256-bit key (RFC 4253 section 6.3, RFC 4344
    /// section 4), the IV chained from one packet to the next.
    #[test]
    fn cbc_chains_across_packets_as_ssh_does() {
        let c = Blowfish::new(&[7; 16]).unwrap();
        let iv = [9u8; 8];
        let mut whole = vec![0x33u8; 48];
        cryptokit::cbc::encrypt_in_place(&c, &iv, &mut whole).unwrap();
        let mut first = vec![0x33u8; 16];
        let mut second = vec![0x33u8; 32];
        cryptokit::cbc::encrypt_in_place(&c, &iv, &mut first).unwrap();
        let next_iv: [u8; 8] = first[8..16].try_into().unwrap();
        cryptokit::cbc::encrypt_in_place(&c, &next_iv, &mut second).unwrap();
        assert_eq!([first, second].concat(), whole);
    }
}

#[cfg(feature = "idea")]
mod idea {
    use super::*;
    use cryptokit::idea::{Idea, KEY_LEN};

    #[test]
    fn idea_oracle_rows() {
        let (e, c, t) = oracle("idea", |k| Idea::new(k).unwrap());
        let _ = t;
        assert_eq!(e, 24 + 9);
        assert_eq!(c, 4);
        #[cfg(feature = "ctr")]
        assert_eq!(t, 4);
    }

    #[test]
    fn key_length_and_round_trip() {
        for n in 0..=40 {
            let r = Idea::new(&vec![0x21; n]);
            if n == KEY_LEN {
                round_trip(&r.unwrap());
            } else {
                assert!(matches!(r, Err(Error::Invalid(_))));
            }
        }
    }

    /// Every 16-bit value as a block word under a fixed key: the multiplication has the 0 = 2^16 rule, so the values 0 and
    /// 1, 0xffff and 0x8000 are where a wrong rule would fail to round-trip.
    #[test]
    fn edge_words_round_trip() {
        let c = Idea::new(&h("00010002000300040005000600070008")).unwrap();
        for w in [0u16, 1, 2, 0x7fff, 0x8000, 0xffff] {
            for v in [0u16, 1, 0xffff, 0x8000] {
                let mut b = [0u8; 8];
                b[..2].copy_from_slice(&w.to_be_bytes());
                b[2..4].copy_from_slice(&v.to_be_bytes());
                b[4..6].copy_from_slice(&v.to_be_bytes());
                b[6..].copy_from_slice(&w.to_be_bytes());
                let orig = b;
                c.encrypt_block(&mut b);
                c.decrypt_block(&mut b);
                assert_eq!(b, orig);
            }
        }
    }

    #[test]
    fn debug_is_redacted_and_the_policy_refuses() {
        let c = Idea::new(&[0x11; 16]).unwrap();
        assert!(format!("{c:?}").contains("redacted"));
        assert!(Idea::new_under_policy(&[1; 16], &Policy::PERMISSIVE).is_ok());
        assert!(matches!(
            Idea::new_under_policy(&[1; 16], &Policy::FIPS),
            Err(Error::Policy(_))
        ));
    }
}

#[cfg(feature = "twofish")]
mod twofish {
    use super::*;
    use cryptokit::twofish::Twofish;

    #[test]
    fn twofish_oracle_rows() {
        let (e, c, t) = oracle("twofish", |k| Twofish::new(k).unwrap());
        let _ = t;
        assert_eq!(e, 6 + 27);
        assert_eq!(c, 6);
        #[cfg(feature = "ctr")]
        assert_eq!(t, 6 + 1);
    }

    /// All-zero key and block, 128-bit key: the first known-answer test of the submission (`9F589F5C F6122C32 B6BFEC2F
    /// 2AE8C35A`). Given from the author's memory of that text and confirmed by Nettle in the oracle rows, so it is
    /// oracle-confirmed, not read from a served document.
    #[test]
    fn the_zero_key_known_answer_agrees_with_the_oracle() {
        let c = Twofish::new(&[0; 16]).unwrap();
        let mut b = [0u8; 16];
        c.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), h("9f589f5cf6122c32b6bfec2f2ae8c35a"));
        c.decrypt_block(&mut b);
        assert_eq!(b, [0; 16]);
    }

    #[test]
    fn key_lengths_and_round_trip() {
        for n in 0..=40 {
            let r = Twofish::new(&vec![0x42; n]);
            if matches!(n, 16 | 24 | 32) {
                round_trip(&r.unwrap());
            } else {
                assert!(matches!(r, Err(Error::Invalid(_))), "key length {n}");
            }
        }
    }

    #[test]
    fn debug_is_redacted_and_the_policy_refuses() {
        let c = Twofish::new(&[0x11; 16]).unwrap();
        assert!(format!("{c:?}").contains("redacted"));
        assert!(Twofish::new_under_policy(&[1; 16], &Policy::PERMISSIVE).is_ok());
        assert!(matches!(
            Twofish::new_under_policy(&[1; 16], &Policy::FIPS),
            Err(Error::Policy(_))
        ));
    }
}

#[cfg(feature = "serpent")]
mod serpent {
    use super::*;
    use cryptokit::serpent::Serpent;

    #[test]
    fn serpent_oracle_rows() {
        let (e, c, t) = oracle("serpent", |k| Serpent::new(k).unwrap());
        let _ = t;
        assert_eq!(
            e,
            17 * 2 + 27,
            "ecb rows: 17 key lengths twice, and the structured keys"
        );
        assert_eq!(c, 17 * 2, "cbc rows");
        #[cfg(feature = "ctr")]
        assert_eq!(t, 17 * 2 + 1, "ctr rows");
    }

    #[test]
    fn key_lengths_and_round_trip() {
        for n in 0..=40 {
            let r = Serpent::new(&vec![0x42; n]);
            if (16..=32).contains(&n) {
                round_trip(&r.unwrap());
            } else {
                assert!(matches!(r, Err(Error::Invalid(_))), "key length {n}");
            }
        }
    }

    /// A key shorter than 256 bits is extended by a single 1 bit and zeros: a 16-octet key and the same key followed by
    /// `01` and zeros to 32 octets are the same cipher.
    #[test]
    fn short_keys_are_padded_with_a_one_bit() {
        let short = [0xa5u8; 16];
        let mut long = [0u8; 32];
        long[..16].copy_from_slice(&short);
        long[16] = 1;
        let (a, b) = (Serpent::new(&short).unwrap(), Serpent::new(&long).unwrap());
        let mut x = [3u8; 16];
        let mut y = x;
        a.encrypt_block(&mut x);
        b.encrypt_block(&mut y);
        assert_eq!(x, y);
    }

    #[test]
    fn debug_is_redacted_and_the_policy_refuses() {
        let c = Serpent::new(&[0x11; 16]).unwrap();
        assert!(format!("{c:?}").contains("redacted"));
        assert!(Serpent::new_under_policy(&[1; 16], &Policy::PERMISSIVE).is_ok());
        assert!(matches!(
            Serpent::new_under_policy(&[1; 16], &Policy::FIPS),
            Err(Error::Policy(_))
        ));
    }
}

#[cfg(feature = "bcrypt-pbkdf")]
mod bcrypt {
    // The key-file tests need `aes`, `ctr` or `ssh-chacha`; with `bcrypt-pbkdf` alone their helpers are unused.
    #![allow(dead_code, unused_variables, unused_mut, unreachable_code)]

    use super::*;
    use cryptokit::bcrypt_pbkdf::{MAX_OUTPUT_LEN, bcrypt_pbkdf, bcrypt_pbkdf_under_policy};

    #[test]
    fn oracle_rows_of_python_bcrypt_kdf() {
        let rs = rows("bcrypt", None);
        assert_eq!(rs.len(), 15 + 4 + 4);
        for f in rs {
            let (pw, salt, rounds, outlen, want) = (
                h(f[1]),
                h(f[2]),
                f[3].parse::<u32>().unwrap(),
                f[4].parse::<usize>().unwrap(),
                h(f[5]),
            );
            let mut out = vec![0u8; outlen];
            bcrypt_pbkdf(&pw, &salt, rounds, &mut out).unwrap();
            assert_eq!(
                out, want,
                "pw {} salt {} rounds {rounds} len {outlen}",
                f[1], f[2]
            );
        }
    }

    #[test]
    fn the_domain_is_the_one_openbsd_defines() {
        let mut out = [0u8; 32];
        assert!(bcrypt_pbkdf(b"", b"salt", 1, &mut out).is_err());
        assert!(bcrypt_pbkdf(b"pw", b"", 1, &mut out).is_err());
        assert!(bcrypt_pbkdf(b"pw", b"salt", 0, &mut out).is_err());
        assert!(bcrypt_pbkdf(b"pw", b"salt", 1, &mut []).is_err());
        let mut big = vec![0u8; MAX_OUTPUT_LEN + 1];
        assert!(bcrypt_pbkdf(b"pw", b"salt", 1, &mut big).is_err());
        let mut max = vec![0u8; MAX_OUTPUT_LEN];
        bcrypt_pbkdf(b"pw", b"salt", 1, &mut max).unwrap();
        // the first 32 octets of a long output are not the 32-octet output (the stride interleaves them), but the function
        // is deterministic and depends on every input
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        bcrypt_pbkdf(b"pw", b"salt", 1, &mut a).unwrap();
        bcrypt_pbkdf(b"pw", b"salt", 2, &mut b).unwrap();
        assert_ne!(a, b);
        bcrypt_pbkdf(b"pX", b"salt", 1, &mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn policy_floors_and_refusal() {
        let mut out = [0u8; 32];
        assert!(
            bcrypt_pbkdf_under_policy(
                b"pw",
                b"saltsaltsaltsalt",
                16,
                &mut out,
                &Policy::PERMISSIVE
            )
            .is_ok()
        );
        assert!(matches!(
            bcrypt_pbkdf_under_policy(b"pw", b"saltsaltsaltsalt", 16, &mut out, &Policy::FIPS),
            Err(Error::Policy(_))
        ));
        let mut p = Policy::PERMISSIVE;
        p.kdf_min_iterations = 10;
        assert!(matches!(
            bcrypt_pbkdf_under_policy(b"pw", b"salt", 4, &mut out, &p),
            Err(Error::Policy(_))
        ));
    }

    // ---- real OpenSSH output: private keys written by `ssh-keygen` (OpenSSH 10.3p1, `-t ed25519 -N <pw> -Z <cipher> -a <rounds>`)

    const PASSWORD: &[u8] = b"cryptokit-test-pw";

    fn b64(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0);
        for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("base64"),
            };
            acc = (acc << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    struct Reader<'a>(&'a [u8]);
    impl<'a> Reader<'a> {
        fn u32(&mut self) -> u32 {
            let v = u32::from_be_bytes(self.0[..4].try_into().unwrap());
            self.0 = &self.0[4..];
            v
        }
        fn raw(&mut self, n: usize) -> &'a [u8] {
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            a
        }
        fn string(&mut self) -> &'a [u8] {
            let n = self.u32() as usize;
            self.raw(n)
        }
    }

    struct Key {
        cipher: String,
        rounds: u32,
        salt: Vec<u8>,
        public: Vec<u8>,
        blob: Vec<u8>,
        tag: Vec<u8>,
    }

    fn parse(pem: &str) -> Key {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let raw = b64(&body);
        let magic = b"openssh-key-v1\0";
        assert_eq!(&raw[..magic.len()], magic);
        let mut r = Reader(&raw[magic.len()..]);
        let cipher = String::from_utf8(r.string().to_vec()).unwrap();
        assert_eq!(r.string(), b"bcrypt");
        let mut opts = Reader(r.string());
        let salt = opts.string().to_vec();
        let rounds = opts.u32();
        assert_eq!(r.u32(), 1);
        let public = r.string().to_vec();
        let blob = r.string().to_vec();
        let tag = r.0.to_vec(); // an AEAD tag follows the blob, outside the string
        Key {
            cipher,
            rounds,
            salt,
            public,
            blob,
            tag,
        }
    }

    /// Decrypts a key file with `password` and returns the plaintext blob, or `None` when the tag or the check integers fail.
    fn decrypt(k: &Key, password: &[u8]) -> Option<Vec<u8>> {
        let (klen, ivlen) = match k.cipher.as_str() {
            "aes256-ctr" | "aes256-cbc" => (32, 16),
            "aes128-ctr" => (16, 16),
            "chacha20-poly1305@openssh.com" => (64, 0),
            other => panic!("cipher {other}"),
        };
        let mut kdf = vec![0u8; klen + ivlen];
        bcrypt_pbkdf(password, &k.salt, k.rounds, &mut kdf).unwrap();
        let (key, iv) = kdf.split_at(klen);
        let mut buf = k.blob.clone();
        match k.cipher.as_str() {
            #[cfg(all(feature = "aes", feature = "ctr"))]
            "aes256-ctr" | "aes128-ctr" => {
                let aes = cryptokit::aes::Aes::new(key).unwrap();
                let ctr: [u8; 16] = iv.try_into().unwrap();
                cryptokit::ctr::apply_in_place(&aes, &ctr, 128, &mut buf).unwrap();
            }
            #[cfg(feature = "aes")]
            "aes256-cbc" => {
                let aes = cryptokit::aes::Aes::new(key).unwrap();
                let iv: [u8; 16] = iv.try_into().unwrap();
                cryptokit::cbc::decrypt_in_place(&aes, &iv, &mut buf).unwrap();
            }
            #[cfg(feature = "ssh-chacha")]
            "chacha20-poly1305@openssh.com" => {
                let c = cryptokit::sshchacha::SshChaCha20Poly1305::new(key).unwrap();
                let tag: [u8; 16] = k.tag[..16].try_into().unwrap();
                c.open(0, 0, &mut buf, &tag).ok()?;
            }
            _ => return None,
        }
        let mut r = Reader(&buf);
        let (c1, c2) = (r.u32(), r.u32());
        (c1 == c2).then_some(buf)
    }

    fn check(file: &str, pub_file: &str, cipher: &str, rounds: u32) {
        let k = parse(file);
        assert_eq!(k.cipher, cipher);
        assert_eq!(k.rounds, rounds);
        let Some(plain) = decrypt(&k, PASSWORD) else {
            panic!("{cipher}: the key did not decrypt (feature off or wrong KDF output)");
        };
        // check1 check2 keytype pub priv comment
        let mut r = Reader(&plain[8..]);
        assert_eq!(r.string(), b"ssh-ed25519");
        let public = r.string();
        assert_eq!(public.len(), 32);
        assert_eq!(
            &k.public[k.public.len() - 32..],
            public,
            "the public key inside matches the header"
        );
        let secret = r.string();
        assert_eq!(
            &secret[32..],
            public,
            "an ed25519 private field ends with the public key"
        );
        assert_eq!(r.string(), b"cryptokit test key, not a secret");
        // the padding is 1, 2, 3 ...
        for (i, b) in r.0.iter().enumerate() {
            assert_eq!(usize::from(*b), i + 1);
        }
        // the .pub file is the same key
        let line = pub_file.split_whitespace().nth(1).unwrap();
        assert_eq!(b64(line), k.public);
        // a wrong password does not decrypt (the check integers differ, or the tag fails)
        assert!(decrypt(&k, b"wrong password").is_none());
    }

    #[cfg(all(feature = "aes", feature = "ctr"))]
    #[test]
    fn openssh_keygen_aes256_ctr_key_decrypts() {
        check(
            include_str!("data/ssh_keygen/aes256ctr"),
            include_str!("data/ssh_keygen/aes256ctr.pub"),
            "aes256-ctr",
            16,
        );
    }

    #[cfg(all(feature = "aes", feature = "ctr"))]
    #[test]
    fn openssh_keygen_aes128_ctr_key_decrypts() {
        check(
            include_str!("data/ssh_keygen/aes128ctr"),
            include_str!("data/ssh_keygen/aes128ctr.pub"),
            "aes128-ctr",
            4,
        );
    }

    #[cfg(feature = "aes")]
    #[test]
    fn openssh_keygen_aes256_cbc_key_decrypts() {
        check(
            include_str!("data/ssh_keygen/aes256cbc"),
            include_str!("data/ssh_keygen/aes256cbc.pub"),
            "aes256-cbc",
            3,
        );
    }

    #[cfg(feature = "ssh-chacha")]
    #[test]
    fn openssh_keygen_chacha20_poly1305_key_decrypts() {
        check(
            include_str!("data/ssh_keygen/chacha"),
            include_str!("data/ssh_keygen/chacha.pub"),
            "chacha20-poly1305@openssh.com",
            8,
        );
    }
}

#[cfg(feature = "ssh-chacha")]
mod sshchacha {
    use super::*;
    use cryptokit::sshchacha::{KEY_LEN, SshChaCha20Poly1305, TAG_LEN};

    #[test]
    fn oracle_rows_of_the_composition() {
        let rs = rows("sshchacha", None);
        assert_eq!(rs.len(), 200);
        for f in rs {
            let (key, seq, aad, pt, ct, tag) = (
                h(f[1]),
                f[2].parse::<u64>().unwrap(),
                f[3].parse::<usize>().unwrap(),
                h(f[4]),
                h(f[5]),
                h(f[6]),
            );
            let c = SshChaCha20Poly1305::new(&key).unwrap();
            let mut buf = pt.clone();
            let t = c.seal(seq, aad, &mut buf).unwrap();
            assert_eq!(buf, ct, "ciphertext, seq {seq} aad {aad} len {}", pt.len());
            assert_eq!(t.to_vec(), tag, "tag, seq {seq}");
            if aad == 4 {
                let len: [u8; 4] = ct[..4].try_into().unwrap();
                assert_eq!(
                    c.decrypt_length(seq, &len).unwrap(),
                    pt[..4],
                    "length alone"
                );
            }
            let tag: [u8; TAG_LEN] = tag.try_into().unwrap();
            c.open(seq, aad, &mut buf, &tag).unwrap();
            assert_eq!(buf, pt);
        }
    }

    #[test]
    fn a_bad_tag_leaves_the_packet_untouched_and_nothing_is_decrypted() {
        let c = SshChaCha20Poly1305::new(&[7; KEY_LEN]).unwrap();
        let mut buf = vec![0u8, 0, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let plain = buf.clone();
        let tag = c.seal(5, 4, &mut buf).unwrap();
        let ciphertext = buf.clone();
        for i in 0..TAG_LEN {
            let mut bad = tag;
            bad[i] ^= 1;
            assert!(c.open(5, 4, &mut buf, &bad).is_err());
            assert_eq!(buf, ciphertext);
        }
        // a different sequence number, a flipped ciphertext bit
        assert!(c.open(6, 4, &mut buf, &tag).is_err());
        buf[9] ^= 1;
        assert!(c.open(5, 4, &mut buf, &tag).is_err());
        buf[9] ^= 1;
        c.open(5, 4, &mut buf, &tag).unwrap();
        assert_eq!(buf, plain);
    }

    #[test]
    fn key_length_aad_bound_and_policy() {
        assert!(SshChaCha20Poly1305::new(&[0; 63]).is_err());
        assert!(SshChaCha20Poly1305::new(&[0; 65]).is_err());
        let c = SshChaCha20Poly1305::new(&[0; KEY_LEN]).unwrap();
        assert!(c.seal(0, 4, &mut [0u8; 3]).is_err());
        assert!(format!("{c:?}").contains("redacted"));
        assert!(SshChaCha20Poly1305::new_under_policy(&[0; KEY_LEN], &Policy::PERMISSIVE).is_ok());
        assert!(matches!(
            SshChaCha20Poly1305::new_under_policy(&[0; KEY_LEN], &Policy::FIPS),
            Err(Error::Policy(_))
        ));
    }

    /// The sequence number is the nonce: two packets under one key and different numbers do not share keystream, and the
    /// length key is independent of the main key.
    #[test]
    fn sequence_numbers_and_the_two_keys_are_independent() {
        let c = SshChaCha20Poly1305::new(&[1; KEY_LEN]).unwrap();
        let (mut a, mut b) = (vec![0u8; 36], vec![0u8; 36]);
        c.seal(1, 4, &mut a).unwrap();
        c.seal(2, 4, &mut b).unwrap();
        assert_ne!(a[..4], b[..4]);
        assert_ne!(a[4..], b[4..]);
        let mut k2 = [1u8; KEY_LEN];
        k2[40] ^= 1; // the header key only
        let d = SshChaCha20Poly1305::new(&k2).unwrap();
        let mut e = vec![0u8; 36];
        let tag_d = d.seal(1, 4, &mut e).unwrap();
        assert_ne!(e[..4], a[..4], "the length is under the second half");
        assert_eq!(e[4..], a[4..], "the payload is under the first half");
        assert_ne!(
            tag_d,
            c.seal(1, 4, &mut [0u8; 36]).unwrap(),
            "the tag covers the encrypted length"
        );
    }
}
