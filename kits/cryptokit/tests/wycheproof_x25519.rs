//! Project Wycheproof X25519. `acceptable` cases (twist points, non-canonical `u`, low order): the raw function gives
//! the file's value in every case, and `diffie_hellman` refuses exactly the all-zero ones (RFC 7748 6.1).
#![cfg(feature = "x25519")]

#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::x25519::{SecretKey, diffie_hellman, x25519};
use wp::{Verdict, check};

fn run(file: &str) {
    wp::run(file, |c| {
        let key = |name: &str| -> Result<[u8; 32], String> {
            c.hex(name)
                .try_into()
                .map_err(|_| format!("{name} is not 32 octets"))
        };
        let (public, private, shared) = (key("public")?, key("private")?, key("shared")?);
        check(x25519(&private, &public) == shared, "raw function")?;
        let zero = shared == [0; 32];
        check(
            zero == c.has_flag("ZeroSharedSecret"),
            "the ZeroSharedSecret flag and the value disagree",
        )?;
        check(
            c.verdict == Verdict::Acceptable || (c.verdict == Verdict::Valid && !zero),
            "unexpected verdict",
        )?;
        let dh = diffie_hellman(&SecretKey::from_random_octets(private), &public);
        match dh {
            Ok(z) => check(!zero && *z.as_bytes() == shared, "agreement"),
            Err(_) => check(zero, "non-zero shared secret refused"),
        }
    });
}

wp::files!(run, prefixes ["x25519_"], x25519_raw => "x25519_test");
