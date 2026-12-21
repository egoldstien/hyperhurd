//! Project Wycheproof Ed448 verification: 17 valid and 70 invalid cases, none acceptable, all under the empty
//! context. A case with a malleable `S`, a non-canonical encoding of `R` or a signature of the wrong length must be
//! refused (the module documentation of `cryptokit::ed448`).
#![cfg(feature = "ed448")]

#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::ed448::verify;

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

wp::files!(run, prefixes ["ed448_"], ed448_verify => "ed448_test");
