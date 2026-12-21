//! Argon2 (RFC 9106): the three vectors of section 5 (complete tags), an oracle table for Argon2id at other tag lengths,
//! lane counts and memory sizes, the parameter ranges of section 3.1, the memory bound and the policy.
//!
//! The oracle table was produced with the `cryptography` package 46.0.7 (OpenSSL's Argon2id) and is **oracle data only**:
//! no constant of this crate comes from it. It covers tags of 4, 33, 64, 65, 96, 100, 128 and 1024 octets (the
//! structure of H' in Figure 8), 1 to 8 lanes, a secret value and associated data, and a memory (`m = 47`) that is not
//! a multiple of `4 p` (so `m'` is rounded down, Figure 2).
#![allow(clippy::too_many_lines, clippy::type_complexity)]
#![cfg(feature = "argon2")]

use cryptokit::Error;
use cryptokit::argon2::{Inputs, Params, Variant, argon2, argon2_bounded, argon2_under_policy};
use cryptokit::policy::Policy;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn rfc(variant: Variant) -> Vec<u8> {
    let (p, s, k, x) = ([1u8; 32], [2u8; 16], [3u8; 8], [4u8; 12]);
    let inputs = Inputs {
        password: &p,
        salt: &s,
        secret: &k,
        associated_data: &x,
    };
    let mut out = vec![0u8; 32];
    argon2(variant, &inputs, &Params::new(32, 3, 4).unwrap(), &mut out).unwrap();
    out
}

/// RFC 9106 section 5.1: Argon2d, 32 KiB, 3 passes, 4 lanes, a 32-octet tag.
#[test]
fn rfc9106_argon2d() {
    assert_eq!(
        rfc(Variant::Argon2d),
        h(
            "51 2b 39 1b 6f 11 62 97 53 71 d3 09 19 73 42 94 f8 68 e3 be 39 84 f3 c1 a1 3a 4d b9 fa be 4a cb"
        )
    );
}

/// Section 5.2: Argon2i.
#[test]
fn rfc9106_argon2i() {
    assert_eq!(
        rfc(Variant::Argon2i),
        h(
            "c8 14 d9 d1 dc 7f 37 aa 13 f0 d7 7f 24 94 bd a1 c8 de 6b 01 6d d3 88 d2 99 52 a4 c4 67 2b 6c e8"
        )
    );
}

/// Section 5.3: Argon2id.
#[test]
fn rfc9106_argon2id() {
    assert_eq!(
        rfc(Variant::Argon2id),
        h(
            "0d 64 0d f5 8d 78 76 6c 08 c0 37 a3 4a 8b 53 c9 d0 1e f0 45 2d 75 b6 5e b5 25 20 e9 6b 01 e6 59"
        )
    );
}

/// Oracle table (`m`, `t`, `p`, `T`, password, salt, secret, associated data, tag or `sha256:` of a long tag), Argon2id.
const ORACLE: &[(u32, u32, u32, usize, &str, &str, &str, &str, &str)] = &[
    (8, 1, 1, 4, "00", "0001020304050607", "", "", "bfbbe258"),
    (
        8,
        1,
        1,
        64,
        "0708",
        "030405060708090a0b",
        "",
        "6164",
        "0017c9df5b3e9517e2da908aa56c962d56890971da0bfe35de295e1ee96e0183ba3fe2ea6519e3706013a7e311e09437435242c2bf2d2cbcae566e7c34c79648",
    ),
    (
        16,
        2,
        2,
        65,
        "0e0f10",
        "060708090a0b0c0d0e0f",
        "",
        "",
        "08d57de01cc1ec364501629b4270b0ea84d7d53d4d90b3b91921de1e9c241737cd80a6e03ac3ea64f1926cdbb4c99172f3a3435bb1853221422a20e684663faaa2",
    ),
    (
        24,
        1,
        3,
        96,
        "15161718",
        "090a0b0c0d0e0f10111213",
        "736b736b736b",
        "616461646164",
        "cf312821ac8292547377173a5b0463fa813cda787a6040c3425362f7f295a26bc9b06ea2af826a818c66b6b07ff3a90a90b5865c4129e3f56e049cadce86ac5b84505ce9e7411c85353c6da6118122edbef9a715ccd12da20fd19249903ffb48",
    ),
    (
        64,
        2,
        4,
        100,
        "1c1d1e1f20",
        "0c0d0e0f1011121314151617",
        "",
        "",
        "186757d6faeb2d44d381ce4c11a696eedcc84e54f5b2618c79dc95066e16871446e07cea3ad36de8ca4139d7400a5c81399b24ba48edcc23170f213fcde7cda3d123a3342f018fe1a06558273fb1d20f3f28c5fc56b6fad5035da0b18027cdb1333fe8a2",
    ),
    (
        100,
        1,
        1,
        1024,
        "232425262728",
        "0f101112131415161718191a1b",
        "",
        "61646164616461646164",
        "sha256:fc1ef6128f4f92959c0f65dc2559f733b7fe9a9bf226b2553cf9cf5fa41829a3",
    ),
    (
        256,
        1,
        8,
        33,
        "2a2b2c2d2e2f30",
        "12131415161718191a1b1c1d1e1f",
        "736b736b736b736b736b736b",
        "",
        "423adbaa1ac2078b0586593498ab7ef77bb9e06d92e32de8fa3f34c9cfe46f3fb0",
    ),
    (
        47,
        3,
        2,
        128,
        "3132333435363738",
        "15161718191a1b1c1d1e1f20212223",
        "",
        "6164616461646164616461646164",
        "cab904051edfa6d5ba9af7245e98daba481328a31fc09840ab9256e1a052686fdb270d018021f35fb025455c125d03fe3a70c0a205fcc2890bbf8e4973c5abffc2f256f4c08954609897ce3e6facfb6a39f2292ace5c5dd08e7e04618b6cfa5b7d9f87bcdc3802844f35127baf177258756d0e994858146d7dd78b75fda1c4fa",
    ),
];

#[test]
fn argon2id_oracle_table() {
    for &(m, t, p, tag, pw, salt, secret, ad, want) in ORACLE {
        let (pw, salt, secret, ad) = (h(pw), h(salt), h(secret), h(ad));
        let inputs = Inputs {
            password: &pw,
            salt: &salt,
            secret: &secret,
            associated_data: &ad,
        };
        let mut out = vec![0u8; tag];
        argon2(
            Variant::Argon2id,
            &inputs,
            &Params::new(m, t, p).unwrap(),
            &mut out,
        )
        .unwrap();
        if let Some(digest) = want.strip_prefix("sha256:") {
            // the 1024-octet tags are kept as their SHA-256, which needs the `sha2` feature
            #[cfg(feature = "sha2")]
            {
                use cryptokit::hash::Hash;
                assert_eq!(
                    cryptokit::sha2::Sha256::digest(&out).as_bytes(),
                    &h(digest)[..],
                    "m={m} t={t} p={p} T={tag}"
                );
            }
            #[cfg(not(feature = "sha2"))]
            let _ = digest;
        } else {
            assert_eq!(out, h(want), "m={m} t={t} p={p} T={tag}");
        }
    }
}

/// The type is part of `H_0` and of the addressing: the same inputs give three different tags.
#[test]
fn variants_differ() {
    let (d, i, id) = (
        rfc(Variant::Argon2d),
        rfc(Variant::Argon2i),
        rfc(Variant::Argon2id),
    );
    assert!(d != i && i != id && d != id);
}

/// The secret value and the associated data are inputs of `H_0`.
#[test]
fn secret_and_associated_data_matter() {
    let params = Params::new(16, 1, 1).unwrap();
    let run = |k: &[u8], x: &[u8]| {
        let inputs = Inputs {
            password: b"pw",
            salt: b"saltsalt",
            secret: k,
            associated_data: x,
        };
        let mut out = [0u8; 16];
        argon2(Variant::Argon2id, &inputs, &params, &mut out).unwrap();
        out
    };
    let base = run(b"", b"");
    assert_ne!(base, run(b"k", b""));
    assert_ne!(base, run(b"", b"x"));
    assert_ne!(run(b"k", b""), run(b"", b"k"));
}

/// Section 3.1: `p` is 1 to `2^24 - 1`, `m >= 8 p`, `t >= 1`, a tag of at least 4 octets.
#[test]
fn parameter_ranges() {
    assert!(Params::new(8, 1, 1).is_ok());
    assert!(matches!(Params::new(7, 1, 1), Err(Error::Invalid(_))));
    assert!(matches!(Params::new(8, 0, 1), Err(Error::Invalid(_))));
    assert!(matches!(Params::new(8, 1, 0), Err(Error::Invalid(_))));
    assert!(matches!(Params::new(15, 1, 2), Err(Error::Invalid(_))));
    assert!(Params::new(16, 1, 2).is_ok());
    assert!(matches!(
        Params::new(u32::MAX, 1, 1 << 24),
        Err(Error::Invalid(_))
    ));
    assert!(Params::new(u32::MAX, 1, (1 << 24) - 1).is_ok());
    let params = Params::new(8, 1, 1).unwrap();
    for tag in [0usize, 1, 3] {
        assert!(matches!(
            argon2(
                Variant::Argon2id,
                &Inputs::new(b"p", b"saltsalt"),
                &params,
                &mut vec![0u8; tag]
            ),
            Err(Error::Invalid(_))
        ));
    }
    let p = Params::new(47, 3, 2).unwrap();
    assert_eq!(p.blocks(), 40);
    assert_eq!((p.memory_kib(), p.passes(), p.lanes()), (47, 3, 2));
}

/// The bound refuses a derivation before it allocates; `u32::MAX` KiB is 4 TiB.
#[test]
fn memory_bound_refuses_before_allocating() {
    let params = Params::new(1024, 1, 1).unwrap();
    let need = params.memory_bytes().unwrap();
    assert_eq!(need, 1024 * 1024 + 4096);
    let mut out = [0u8; 32];
    let inputs = Inputs::new(b"p", b"saltsalt");
    assert!(matches!(
        argon2_bounded(Variant::Argon2id, &inputs, &params, need - 1, &mut out),
        Err(Error::TooLong(_))
    ));
    argon2_bounded(Variant::Argon2id, &inputs, &params, need, &mut out).unwrap();
    let huge = Params::new(u32::MAX, 1, 1).unwrap();
    assert!(matches!(
        argon2_bounded(Variant::Argon2id, &inputs, &huge, 1 << 30, &mut out),
        Err(Error::TooLong(_))
    ));
}

#[test]
fn policy_floors_and_ceiling() {
    let params = Params::new(1024, 2, 1).unwrap();
    let mem = params.memory_bytes().unwrap();
    let inputs = Inputs::new(b"pw", b"saltsaltsaltsalt");
    let mut plain = [0u8; 32];
    argon2(Variant::Argon2id, &inputs, &params, &mut plain).unwrap();
    let mut out = [0u8; 32];
    argon2_under_policy(
        Variant::Argon2id,
        &inputs,
        &params,
        &mut out,
        &Policy::PERMISSIVE,
    )
    .unwrap();
    assert_eq!(out, plain);
    let refused = |pol: &Policy| {
        matches!(
            argon2_under_policy(Variant::Argon2id, &inputs, &params, &mut [0u8; 32], pol),
            Err(Error::Policy(_))
        )
    };
    let mut pol = Policy::PERMISSIVE;
    pol.kdf_min_memory_bytes = mem + 1;
    assert!(refused(&pol));
    let mut pol = Policy::PERMISSIVE;
    pol.kdf_max_memory_bytes = mem - 1;
    assert!(refused(&pol));
    let mut pol = Policy::PERMISSIVE;
    pol.kdf_min_iterations = 3;
    assert!(refused(&pol));
    pol.kdf_min_iterations = 2;
    assert!(!refused(&pol));
    let mut pol = Policy::PERMISSIVE;
    pol.kdf_min_salt_len = 17;
    assert!(refused(&pol));
    assert!(refused(&Policy::FIPS));
}

/// `Inputs` shows no octet of the password in `Debug`.
#[test]
fn inputs_debug_is_redacted() {
    let s = format!("{:?}", Inputs::new(b"hunter2hunter2", b"salt"));
    assert!(!s.contains("hunter") && !s.contains("104"), "{s}");
}
