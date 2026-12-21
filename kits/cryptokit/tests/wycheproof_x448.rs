//! Project Wycheproof X448 (`x448_test.json`, raw keys). The `acceptable` cases (twist points, non-canonical `u`, low
//! order): the raw function gives the file's value in every case, and `diffie_hellman` refuses exactly the all-zero
//! ones. The `invalid` cases are public keys longer than 56 octets, which the fixed-size API cannot be given: a
//! conversion to `[u8; 56]` must fail.
#![cfg(feature = "x448")]

#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::x448::{SecretKey, diffie_hellman, x448};
use wp::{Verdict, check};

fn run(file: &str) {
    wp::run(file, |c| {
        let public = c.hex("public");
        let private = c.hex("private");
        let shared = c.hex("shared");
        if c.verdict == Verdict::Invalid {
            check(
                c.has_flag("PublicKeyTooLong"),
                "an invalid case that is not a long public key",
            )?;
            return check(
                <[u8; 56]>::try_from(public.as_slice()).is_err(),
                "a long public key fits the fixed-size input",
            );
        }
        let key = |name: &str, v: Vec<u8>| -> Result<[u8; 56], String> {
            v.try_into().map_err(|_| format!("{name} is not 56 octets"))
        };
        let (public, private, shared) = (
            key("public", public)?,
            key("private", private)?,
            key("shared", shared)?,
        );
        check(x448(&private, &public) == shared, "raw function")?;
        let zero = shared == [0; 56];
        check(
            zero == c.has_flag("ZeroSharedSecret"),
            "the ZeroSharedSecret flag and the value disagree",
        )?;
        check(
            c.verdict == Verdict::Acceptable || (c.verdict == Verdict::Valid && !zero),
            "unexpected verdict",
        )?;
        match diffie_hellman(&SecretKey::from_random_octets(private), &public) {
            Ok(z) => check(!zero && *z.as_bytes() == shared, "agreement"),
            Err(_) => check(zero, "non-zero shared secret refused"),
        }
    });
}

wp::files!(run, prefixes ["x448_"], x448_raw => "x448_test");
