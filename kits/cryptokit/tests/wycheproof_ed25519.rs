//! Project Wycheproof Ed25519 verification. The `acceptable` cases are keys outside the prime-order subgroup:
//! a key of small order is refused, a key of mixed order is accepted when the signature satisfies the cofactored
//! equation of RFC 8032 section 5.1.7 (the module documentation of `cryptokit::ed25519`).
#![cfg(feature = "ed25519")]

#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::ed25519::verify;

fn run(file: &str) {
    wp::run(file, |c| {
        let public = c.group.field("publicKey").hex("pk");
        // A wrong length cannot be passed to `verify` at all.
        let accepted = match (public.try_into(), c.hex("sig").try_into()) {
            (Ok(public), Ok(signature)) => verify(&public, &c.hex("msg"), &signature).is_ok(),
            _ => false,
        };
        wp::judge(c, accepted, Some(!c.has_flag("SmallOrderPublicKey")))
    });
}

wp::files!(run, prefixes ["ed25519_"], ed25519_verify => "ed25519_test");
