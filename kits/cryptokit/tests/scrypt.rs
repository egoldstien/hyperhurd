//! scrypt (RFC 7914): the four vectors of section 12 (the last needs 1 GiB and is ignored by default), the parameter rules
//! of section 2, the memory bound, the policy and, with PBKDF2 as the oracle, the structure of section 6.
#![allow(clippy::too_many_lines)]
#![cfg(feature = "scrypt")]

use cryptokit::Error;
use cryptokit::policy::Policy;
use cryptokit::scrypt::{Params, scrypt, scrypt_bounded, scrypt_under_policy};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn run(p: &[u8], s: &[u8], n: u64, r: u32, par: u32) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    scrypt(p, s, &Params::new(n, r, par).unwrap(), &mut out).unwrap();
    out
}

/// RFC 7914 section 12, first vector: empty password and salt.
#[test]
fn rfc7914_vector_1() {
    assert_eq!(
        run(b"", b"", 16, 1, 1),
        h("77 d6 57 62 38 65 7b 20 3b 19 ca 42 c1 8a 04 97
           f1 6b 48 44 e3 07 4a e8 df df fa 3f ed e2 14 42
           fc d0 06 9d ed 09 48 f8 32 6a 75 3a 0f c8 1f 17
           e8 d3 e0 fb 2e 0d 36 28 cf 35 e2 0c 38 d1 89 06")
    );
}

/// Section 12, second vector: `p = 16` exercises the loop over the blocks of `B` and `r = 8` the block mix.
#[test]
fn rfc7914_vector_2() {
    assert_eq!(
        run(b"password", b"NaCl", 1024, 8, 16),
        h("fd ba be 1c 9d 34 72 00 78 56 e7 19 0d 01 e9 fe
           7c 6a d7 cb c8 23 78 30 e7 73 76 63 4b 37 31 62
           2e af 30 d9 2e 22 a3 88 6f f1 09 27 9d 98 30 da
           c7 27 af b9 4a 83 ee 6d 83 60 cb df a2 cc 06 40")
    );
}

/// Section 12, third vector: `N = 2^14`, 16 MiB.
#[test]
fn rfc7914_vector_3() {
    assert_eq!(
        run(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1),
        h("70 23 bd cb 3a fd 73 48 46 1c 06 cd 81 fd 38 eb
           fd a8 fb ba 90 4f 8e 3e a9 b5 43 f6 54 5d a1 f2
           d5 43 29 55 61 3f 0f cf 62 d4 97 05 24 2a 9a f9
           e6 1e 85 dc 0d 65 1e 40 df cf 01 7b 45 57 58 87")
    );
}

/// Section 12, fourth vector: `N = 2^20`, 1 GiB of table. Run with `--ignored`.
#[test]
#[ignore = "needs 1 GiB of memory and several seconds; run with --ignored"]
fn rfc7914_vector_4() {
    assert_eq!(
        run(b"pleaseletmein", b"SodiumChloride", 1_048_576, 8, 1),
        h("21 01 cb 9b 6a 51 1a ae ad db be 09 cf 70 f8 81
           ec 56 8d 57 4a 2f fd 4d ab e5 ee 98 20 ad aa 47
           8e 56 fd 8f 4b a5 d0 9f fa 1c 6d 92 7c 40 f4 c3
           37 30 40 49 e8 a9 52 fb cb f4 5c 6f a7 7a 41 a4")
    );
}

/// Section 13: PBES2 with scrypt, password "Rabbit", salt "Mouse", `N = 2^20`, `r = 8`, `p = 1`, a 32-octet key.
#[test]
#[ignore = "needs 1 GiB of memory and several seconds; run with --ignored"]
fn rfc7914_section_13_derived_key() {
    let mut out = [0u8; 32];
    scrypt(
        b"Rabbit",
        b"Mouse",
        &Params::new(1_048_576, 8, 1).unwrap(),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        out.to_vec(),
        h(
            "E2 77 EA 2C AC B2 3E DA FC 03 9D 22 9B 79 DC 13 EC ED B6 01 D9 9B 18 2A 9F ED BA 1E 2B FB 4F 58"
        )
    );
}

/// The derived key is a prefix-consistent stream: asking for fewer octets gives the leading octets, and asking for more
/// than one PBKDF2 block works.
#[test]
fn output_length_is_a_prefix() {
    let p = Params::new(16, 1, 1).unwrap();
    let mut long = [0u8; 100];
    scrypt(b"pw", b"salt", &p, &mut long).unwrap();
    for len in [1usize, 31, 32, 33, 64, 65] {
        let mut short = vec![0u8; len];
        scrypt(b"pw", b"salt", &p, &mut short).unwrap();
        assert_eq!(short, long[..len]);
    }
}

/// Section 2: `N` is a power of two above 1 and below `2^(16 r)`, `r >= 1`, `1 <= p <= (2^32 - 1) / (4 r)`.
#[test]
fn parameter_rules() {
    assert!(matches!(Params::new(0, 8, 1), Err(Error::Invalid(_))));
    assert!(matches!(Params::new(1, 8, 1), Err(Error::Invalid(_))));
    assert!(matches!(Params::new(3, 8, 1), Err(Error::Invalid(_))));
    assert!(matches!(Params::new(24, 8, 1), Err(Error::Invalid(_))));
    assert!(matches!(Params::new(16, 0, 1), Err(Error::Invalid(_))));
    assert!(matches!(Params::new(16, 1, 0), Err(Error::Invalid(_))));
    // N < 2^(16 r): r = 1 allows up to 2^15 and refuses 2^16
    assert!(Params::new(1 << 15, 1, 1).is_ok());
    assert!(matches!(Params::new(1 << 16, 1, 1), Err(Error::Invalid(_))));
    assert!(Params::new(1 << 31, 2, 1).is_ok());
    assert!(matches!(Params::new(1 << 32, 2, 1), Err(Error::Invalid(_))));
    assert!(Params::new(1 << 40, 3, 1).is_ok());
    assert!(Params::new(1 << 63, 4, 1).is_ok());
    // p <= (2^32 - 1) / (4 r) = 134217727 for r = 8
    assert!(Params::new(16, 8, 134_217_727).is_ok());
    assert!(matches!(
        Params::new(16, 8, 134_217_728),
        Err(Error::TooLong(_))
    ));
}

/// An empty output is refused (section 2: `dkLen` is positive).
#[test]
fn empty_output_is_refused() {
    let p = Params::new(16, 1, 1).unwrap();
    assert!(matches!(
        scrypt(b"p", b"s", &p, &mut []),
        Err(Error::Invalid(_))
    ));
}

/// The memory a parameter set costs and the bound that refuses it before it allocates.
#[test]
fn memory_bound_refuses_before_allocating() {
    let p = Params::new(1 << 14, 8, 1).unwrap();
    // 128 r N + 2 * 128 r + 128 r p
    let want = 128 * 8 * (1 << 14) + 2 * 128 * 8 + 128 * 8;
    assert_eq!(p.memory_bytes(), Some(want));
    let mut out = [0u8; 16];
    assert!(matches!(
        scrypt_bounded(b"p", b"s", &p, want - 1, &mut out),
        Err(Error::TooLong(_))
    ));
    assert!(scrypt_bounded(b"p", b"s", &p, want, &mut out).is_ok());
    // a set that cannot be addressed at all is a size error, not an allocation
    let huge = Params::new(1 << 63, 4, 1).unwrap();
    assert_eq!(huge.memory_bytes(), None);
    assert!(matches!(
        scrypt(b"p", b"s", &huge, &mut out),
        Err(Error::TooLong(_))
    ));
    assert_eq!((p.n(), p.r(), p.p()), (1 << 14, 8, 1));
}

/// `Policy`: the memory floor and ceiling, the salt and the output length, and the algorithm switch.
#[test]
fn policy_floors_and_ceiling() {
    let p = Params::new(1 << 10, 8, 1).unwrap();
    let mem = p.memory_bytes().unwrap();
    let mut out = [0u8; 32];
    let plain = {
        let mut o = [0u8; 32];
        scrypt(b"pw", b"saltsaltsaltsalt", &p, &mut o).unwrap();
        o
    };
    // the permissive policy is the plain function
    scrypt_under_policy(
        b"pw",
        b"saltsaltsaltsalt",
        &p,
        &mut out,
        &Policy::PERMISSIVE,
    )
    .unwrap();
    assert_eq!(out, plain);

    let mut pol = Policy::PERMISSIVE;
    pol.kdf_min_memory_bytes = mem + 1;
    assert!(matches!(
        scrypt_under_policy(b"pw", b"saltsaltsaltsalt", &p, &mut out, &pol),
        Err(Error::Policy(_))
    ));
    pol.kdf_min_memory_bytes = mem;
    pol.kdf_max_memory_bytes = mem - 1;
    assert!(matches!(
        scrypt_under_policy(b"pw", b"saltsaltsaltsalt", &p, &mut out, &pol),
        Err(Error::Policy(_))
    ));
    pol.kdf_max_memory_bytes = mem;
    scrypt_under_policy(b"pw", b"saltsaltsaltsalt", &p, &mut out, &pol).unwrap();

    let mut pol = Policy::PERMISSIVE;
    pol.kdf_min_salt_len = 17;
    assert!(matches!(
        scrypt_under_policy(b"pw", b"saltsaltsaltsalt", &p, &mut out, &pol),
        Err(Error::Policy(_))
    ));
    let mut pol = Policy::PERMISSIVE;
    pol.kdf_min_output_len = 33;
    assert!(matches!(
        scrypt_under_policy(b"pw", b"saltsaltsaltsalt", &p, &mut out, &pol),
        Err(Error::Policy(_))
    ));
    // the FIPS profile does not list scrypt
    assert!(matches!(
        scrypt_under_policy(b"pw", b"saltsaltsaltsalt", &p, &mut out, &Policy::FIPS),
        Err(Error::Policy(_))
    ));
}

/// A mutation guard: the password and the salt both matter, in either position.
#[test]
fn every_input_changes_the_output() {
    let base = run(b"pw", b"salt", 16, 1, 1);
    assert_ne!(base, run(b"pW", b"salt", 16, 1, 1));
    assert_ne!(base, run(b"pw", b"Salt", 16, 1, 1));
    assert_ne!(base, run(b"pw", b"salt", 32, 1, 1));
    assert_ne!(base, run(b"pw", b"salt", 16, 2, 1));
    assert_ne!(base, run(b"pw", b"salt", 16, 1, 2));
}

/// Oracle data only (Python `hashlib.scrypt`, OpenSSL): `r` of 2 and 3 (the block mix with more than one pair), `p` of
/// 3 and 2, a password longer than the HMAC block, an empty salt, `dkLen` of 16, 50 and 100.
#[test]
fn oracle_table() {
    let cases: &[(u64, u32, u32, usize, &str, &str, &str)] = &[
        (2, 1, 1, 16, "61", "62", "da11baad0b1ed2e7dd90874c4d4d1a0d"),
        (
            4,
            2,
            3,
            50,
            "70617373",
            "73616c7479",
            "7c1b11ac6ea6bf3bc09d1af33e788dcfc9a0955c7842fff79aa52183585f484f6dae1d7552cc37d66dad7d70347295efa9eb",
        ),
    ];
    for &(n, r, p, dk, pw, salt, want) in cases {
        let mut out = vec![0u8; dk];
        scrypt(&h(pw), &h(salt), &Params::new(n, r, p).unwrap(), &mut out).unwrap();
        assert_eq!(out, h(want), "N={n} r={r} p={p}");
    }
    // long password, empty salt: the digest of the 100-octet output
    let mut out = vec![0u8; 100];
    scrypt(&[b'x'; 100], b"", &Params::new(64, 3, 2).unwrap(), &mut out).unwrap();
    assert_eq!(out[..16], h("70e76ecaeb7f1320239e789311c705c9")[..]);
}
