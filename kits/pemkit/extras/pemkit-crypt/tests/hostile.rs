//! Hostile input never panics and never hangs: truncation, bit flips, depth bombs, crafted lengths, random shapes,
//! odd passwords, under `catch_unwind` (docs/notes/oracles.md for the fixtures, pemkit's `docs/notes/robustness.md`
//! for the method).

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod common;
use common::{Spec, core_data, data, der_of, encrypt, int, oct, pw, seq, tlv};
use pemkit_crypt::{
    CryptError, Options, Prf, decrypt_legacy_pem, decrypt_pkcs8, load_pem, load_pkcs8, oids,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

/// A small iteration cap keeps the sweeps fast: a flipped iteration count is refused instead of computed.
fn fast() -> Options {
    Options {
        max_iterations: 64,
        ..Options::default()
    }
}

fn survives<T>(what: &str, f: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => panic!("panic on {what}"),
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A structure with 2 iterations (so decrypting it is cheap), PRF SHA-256, AES-128 and a real key inside.
fn cheap_structure() -> Vec<u8> {
    let iv = [9u8; 16];
    let key = der_of(&core_data("p256.pk8.pem"));
    let ct = encrypt(&key, "pw", b"0123456789abcdef", 2, Prf::HmacSha256, 16, &iv);
    let mut s = Spec::aes(oids::AES128_CBC, &iv);
    s.iterations = int(2);
    s.prf = Some(common::alg_null(oids::HMAC_SHA256));
    s.build(&ct)
}

fn fixture_structures() -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = [
        "p256.enc-aes256-sha256.pem",
        "p256.enc-aes192-sha1.pem",
        "p256.enc-des3.pem",
        "genpkey-ed25519-aes128.pem",
    ]
    .iter()
    .map(|f| ((*f).to_owned(), der_of(&data(f))))
    .collect();
    v.push(("crafted".into(), cheap_structure()));
    v
}

#[test]
fn every_prefix_of_every_structure_is_refused_without_a_panic() {
    let started = Instant::now();
    for (name, der) in fixture_structures() {
        for n in 0..der.len() {
            let r = survives(&format!("{name}[..{n}]"), || {
                decrypt_pkcs8(&der[..n], &pw("pemkit"), &fast())
            });
            assert!(r.is_err(), "{name}[..{n}] was accepted");
        }
        // The PEM text of the same, cut at every position, may do anything but panic.
        let text = data("p256.enc-aes256-sha256.pem");
        for n in 0..text.len() {
            let _ = survives("pem prefix", || {
                pemkit_crypt::decrypt_pkcs8_pem(&text[..n], &pw("pemkit"), &fast())
            });
            let _ = survives("pem prefix load", || {
                load_pem(&text[..n], &pw("pemkit"), &fast())
            });
        }
    }
    assert!(started.elapsed().as_secs() < 60);
}

#[test]
fn every_single_bit_flip_is_survived() {
    let started = Instant::now();
    let mut accepted = 0usize;
    for (name, der) in fixture_structures() {
        for i in 0..der.len() {
            for bit in 0..8 {
                let mut d = der.clone();
                d[i] ^= 1 << bit;
                let r = survives(&format!("{name} flip {i}:{bit}"), || {
                    decrypt_pkcs8(&d, &pw("pemkit"), &fast())
                });
                if r.is_ok() {
                    accepted += 1;
                }
            }
        }
    }
    // CBC is malleable and the shape check is shallow, so a few flips (in the IV, which only changes block one's
    // plaintext, or in a salt that the cheap structure does not use) may still open: that is not a bug, but it is
    // bounded: nothing but the IV and block-one bits of the crafted structure can do it.
    assert!(accepted < 300, "{accepted} flips were accepted");
    assert!(started.elapsed().as_secs() < 120);
}

#[test]
fn a_flipped_cheap_structure_with_the_right_password_is_typed() {
    // For the crafted structure (2 iterations, right password) every flip is decrypted for real. There is no
    // authentication in PBES2 over CBC, so a flip deep in the key octets still opens (garbled key material is
    // pemkit's to refuse or not); what must hold is that every outcome is typed and that damage to the first
    // ciphertext block, which holds the framing and the version, never reads as a good key.
    let der = cheap_structure();
    let ct_len = 144; // 138 octets of PrivateKeyInfo plus padding
    let ct_start = der.len() - ct_len;
    let mut seen_wrong = 0;
    for i in 0..der.len() {
        for bit in 0..8 {
            let mut d = der.clone();
            d[i] ^= 1 << bit;
            let r = survives("flip", || decrypt_pkcs8(&d, &pw("pw"), &Options::default()));
            match r {
                Ok(_) => assert!(
                    !(ct_start..ct_start + 16).contains(&i),
                    "a flip in the first ciphertext block was accepted ({i}:{bit})"
                ),
                Err(CryptError::WrongPassword) => seen_wrong += 1,
                Err(
                    CryptError::Malformed(_)
                    | CryptError::Der(_)
                    | CryptError::Unsupported(_)
                    | CryptError::IterationLimit { .. },
                ) => {}
                Err(e) => panic!("unexpected {e:?}"),
            }
        }
    }
    assert!(
        seen_wrong >= 16,
        "flips in the first block and the last block read as a wrong password: {seen_wrong}"
    );
}

#[test]
fn legacy_text_cut_and_flipped_is_survived() {
    for f in [
        "rsa512.legacy-aes128.pem",
        "p256.legacy-aes256.pem",
        "rsa512.legacy-des3.pem",
    ] {
        let text = data(f);
        let bytes = text.as_bytes();
        for n in 0..bytes.len() {
            let t = String::from_utf8_lossy(&bytes[..n]).into_owned();
            let r = survives("legacy prefix", || decrypt_legacy_pem(&t, &pw("pemkit")));
            if n + 30 < bytes.len() {
                assert!(r.is_err(), "{f}[..{n}] was accepted");
            }
            let _ = survives("legacy prefix load", || {
                load_pem(&t, &pw("pemkit"), &fast())
            });
        }
        for i in 0..bytes.len() {
            for bit in 0..8 {
                let mut b = bytes.to_vec();
                b[i] ^= 1 << bit;
                let t = String::from_utf8_lossy(&b).into_owned();
                let _ = survives("legacy flip", || decrypt_legacy_pem(&t, &pw("pemkit")));
            }
        }
    }
}

#[test]
fn depth_bombs_and_crafted_lengths() {
    let started = Instant::now();
    // Nested SEQUENCEs 1..=5000 deep, definite and indefinite, and nested in the places the reader descends into.
    for depth in (1..=5000usize)
        .step_by(7)
        .chain([32, 33, 64, 511, 512, 513])
    {
        let mut inner = vec![0x05, 0x00];
        for _ in 0..depth {
            inner = tlv(0x30, &inner);
        }
        let _ = survives("depth", || decrypt_pkcs8(&inner, &pw("x"), &fast()));
        let mut indef = vec![0x05, 0x00];
        for _ in 0..depth {
            let mut n = vec![0x30, 0x80];
            n.extend(indef);
            n.extend([0, 0]);
            indef = n;
        }
        let ber = Options {
            encoding: pemkit::Encoding::Ber,
            ..fast()
        };
        let _ = survives("indefinite depth", || decrypt_pkcs8(&indef, &pw("x"), &ber));
        // The deep element in the algorithm's parameters.
        let algo = tlv(0x30, &[&common::oid(oids::ID_PBES2)[..], &inner].concat());
        let _ = survives("depth in params", || {
            decrypt_pkcs8(&seq(&[&algo, &oct(&[0; 16])]), &pw("x"), &fast())
        });
        // Unclosed: indefinite lengths with no end.
        let mut unclosed = Vec::new();
        for _ in 0..depth {
            unclosed.extend([0x30, 0x80]);
        }
        let _ = survives("unclosed", || decrypt_pkcs8(&unclosed, &pw("x"), &ber));
    }
    // Crafted length fields at the top and inside.
    let good = cheap_structure();
    for len in [
        vec![0x84, 0xff, 0xff, 0xff, 0xff],
        vec![0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        vec![0x81, 0x00],
        vec![0x82, 0x00, 0x05],
        vec![0x80],
        vec![0xff],
        vec![0x83, 0x01, 0x00, 0x00],
    ] {
        for at in [0usize, 2, 4, good.len() / 2] {
            let mut d = good.clone();
            d.splice(at + 1..at + 2, len.iter().copied());
            let _ = survives("length", || decrypt_pkcs8(&d, &pw("pw"), &fast()));
            let _ = survives("length ber", || {
                decrypt_pkcs8(
                    &d,
                    &pw("pw"),
                    &Options {
                        encoding: pemkit::Encoding::Ber,
                        ..fast()
                    },
                )
            });
        }
    }
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
}

#[test]
fn random_shapes_and_random_octets_are_refused_or_survived() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let good = cheap_structure();
    let started = Instant::now();
    for round in 0..20_000 {
        let mut d = match round % 4 {
            0 => (0..rng.below(120))
                .map(|_| rng.next() as u8)
                .collect::<Vec<u8>>(),
            1 => {
                // Well-framed noise: SEQUENCE of random TLVs.
                let mut body = Vec::new();
                for _ in 0..rng.below(6) {
                    let tag = [0x02u8, 0x04, 0x05, 0x06, 0x30, 0x31, 0xa0][rng.below(7)];
                    let content: Vec<u8> = (0..rng.below(40)).map(|_| rng.next() as u8).collect();
                    body.extend(tlv(tag, &content));
                }
                tlv(0x30, &body)
            }
            2 => good.clone(),
            _ => {
                // The valid shell with a random replacement of a random span.
                let mut g = good.clone();
                let a = rng.below(g.len());
                let b = (a + rng.below(8)).min(g.len());
                let fill: Vec<u8> = (0..rng.below(8)).map(|_| rng.next() as u8).collect();
                g.splice(a..b, fill);
                g
            }
        };
        if round % 4 == 2 {
            let i = rng.below(d.len());
            d[i] = rng.next() as u8;
        }
        let _ = survives("random", || decrypt_pkcs8(&d, &pw("pw"), &fast()));
        let _ = survives("random load", || load_pkcs8(&d, &pw("pw"), &fast()));
    }
    // Random text for the legacy and PBES2 PEM readers.
    for _ in 0..3000 {
        let n = rng.below(300);
        let alphabet = b"-----BEGIN ENCRYPTED PRIVATE KEY\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\r\n=+/ AZaz09";
        let t: String = (0..n)
            .map(|_| alphabet[rng.below(alphabet.len())] as char)
            .collect();
        let _ = survives("random text", || load_pem(&t, &pw("pw"), &fast()));
        let _ = survives("random text legacy", || decrypt_legacy_pem(&t, &pw("pw")));
    }
    assert!(started.elapsed().as_secs() < 120, "{:?}", started.elapsed());
}

#[test]
fn odd_passwords_are_survived() {
    let der = cheap_structure();
    let long = vec![b'a'; 1 << 20];
    let all: Vec<u8> = (0..=255u8).collect();
    for p in [
        &b""[..],
        b"\0",
        b"\0\0\0",
        &long,
        &all,
        "pässwörd".as_bytes(),
        &[0xff, 0xfe],
    ] {
        let r = survives("password", || {
            decrypt_pkcs8(&der, &pemkit_crypt::Password::new(p), &Options::default())
        });
        assert_eq!(r.unwrap_err(), CryptError::WrongPassword);
        let _ = survives("password legacy", || {
            decrypt_legacy_pem(
                &data("rsa512.legacy-aes128.pem"),
                &pemkit_crypt::Password::new(p),
            )
        });
    }
}

#[test]
fn a_huge_salt_and_a_huge_ciphertext_cost_bounded_time() {
    let started = Instant::now();
    let mut s = Spec::aes(oids::AES128_CBC, &[0; 16]);
    s.salt = oct(&vec![7u8; 1 << 20]);
    s.iterations = int(2);
    let big_ct = vec![0u8; 1 << 20];
    let r = decrypt_pkcs8(&s.build(&big_ct), &pw("pw"), &Options::default());
    assert_eq!(r.unwrap_err(), CryptError::WrongPassword);
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}
