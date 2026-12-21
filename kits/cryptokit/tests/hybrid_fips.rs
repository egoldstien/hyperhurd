//! The hybrid and composite constructions in the `fips-mode`, entered for real (its own test binary: the switch is one way).
//!
//! What the mode does with them: the TLS groups with an NIST curve are the ML-KEM and ECDH of the mode, concatenated, and
//! work; the groups with X25519 or X448 are refused through the component (not approved, SP 800-56A), as an error and not a
//! panic; the SSH combiner is refused outright (RFC 10042 appendix B says only that it "appears" approved, and there is no
//! self-test here); `OpenPGP` key material from a stored seed is refused, and composite signatures are refused (no NIST text on
//! them was read). **The mode is not a FIPS 140-3 validation** (`docs/notes/fips-selftests.md`).

#![cfg(all(feature = "fips-mode", feature = "full"))]
#![allow(clippy::pedantic)]

use std::sync::OnceLock;

use cryptokit::composite::{OpenPgpSig, OpenPgpSigningKey};
use cryptokit::error::Error;
use cryptokit::fips;
use cryptokit::hybrid::{
    OpenPgpKem, OpenPgpKemSecretKey, SshClientKey, SshMethod, TlsClientKey, TlsGroup,
    ssh_server_reply, tls_encapsulate,
};
use cryptokit::random::{Random, RandomError};

struct Script(Vec<u8>);

impl Script {
    fn bytes(n: usize, seed: u8) -> Self {
        let mut x = seed;
        Self(
            (0..n)
                .map(|_| {
                    x = x.wrapping_mul(167).wrapping_add(13);
                    x
                })
                .collect(),
        )
    }
}

impl Random for Script {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        if self.0.len() < out.len() {
            return Err(RandomError);
        }
        let rest = self.0.split_off(out.len());
        out.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

/// Keys that cannot be made in the mode, made before it.
struct Setup {
    pgp: OpenPgpKemSecretKey,
    pgp_ciphertext: Vec<u8>,
    signing: OpenPgpSigningKey,
    signature: Vec<u8>,
    ssh: (SshClientKey, Vec<u8>, Vec<u8>),
}

fn enter() -> &'static Setup {
    static SETUP: OnceLock<Setup> = OnceLock::new();
    let setup = SETUP.get_or_init(|| {
        let pgp =
            OpenPgpKemSecretKey::generate(OpenPgpKem::MlKem768X25519, &mut Script::bytes(400, 1))
                .unwrap();
        let (pgp_ciphertext, _) = pgp
            .public_key()
            .encapsulate(&mut Script::bytes(400, 2))
            .unwrap();
        let signing =
            OpenPgpSigningKey::generate(OpenPgpSig::MlDsa65Ed25519, &mut Script::bytes(400, 3))
                .unwrap();
        let signature = signing.sign(&[7; 32], &mut Script::bytes(400, 4)).unwrap();
        let method = SshMethod::Mlkem768Nistp256Sha256;
        let (ssh_client, init) =
            SshClientKey::generate(method, &mut Script::bytes(400, 7)).unwrap();
        let (reply, _) = ssh_server_reply(method, &init, &mut Script::bytes(400, 8)).unwrap();
        Setup {
            ssh: (ssh_client, init, reply),
            pgp,
            pgp_ciphertext,
            signing,
            signature,
        }
    });
    fips::enable();
    assert!(fips::is_enabled());
    setup
}

fn refused<T: std::fmt::Debug>(result: Result<T, Error>) {
    assert!(matches!(result, Err(Error::Fips(_))), "{result:?}");
}

#[test]
fn the_nist_curve_groups_still_work_and_x25519_is_refused_not_panicked() {
    let _ = enter();
    for group in [TlsGroup::SecP256r1MlKem768, TlsGroup::SecP384r1MlKem1024] {
        let (key, share) = TlsClientKey::generate(group, &mut Script::bytes(400, 5)).unwrap();
        let (server_share, secret) =
            tls_encapsulate(group, &share, &mut Script::bytes(400, 6)).unwrap();
        assert_eq!(
            key.decapsulate(&server_share).unwrap().as_bytes(),
            secret.as_bytes()
        );
    }
    refused(TlsClientKey::generate(
        TlsGroup::X25519MlKem768,
        &mut Script::bytes(400, 5),
    ));
}

#[test]
fn the_ssh_combiner_is_refused() {
    let setup = enter();
    // an exchange made before the mode: both sides now fail at the combiner (the components still work in the mode)
    let method = SshMethod::Mlkem768Nistp256Sha256;
    let (client, init, reply) = &setup.ssh;
    refused(ssh_server_reply(method, init, &mut Script::bytes(400, 8)));
    refused(client.finish(reply));
    refused(SshClientKey::generate(
        SshMethod::Mlkem768X25519Sha256,
        &mut Script::bytes(400, 7),
    ));
}

#[test]
fn openpgp_composites_are_refused() {
    let setup = enter();
    refused(setup.pgp.decapsulate(&setup.pgp_ciphertext));
    refused(
        setup
            .pgp
            .public_key()
            .encapsulate(&mut Script::bytes(400, 9)),
    );
    refused(OpenPgpKemSecretKey::generate(
        OpenPgpKem::MlKem768X25519,
        &mut Script::bytes(400, 1),
    ));
    refused(OpenPgpKemSecretKey::from_bytes(
        OpenPgpKem::MlKem768X25519,
        &[0; 96],
    ));
    refused(OpenPgpSigningKey::generate(
        OpenPgpSig::MlDsa65Ed25519,
        &mut Script::bytes(400, 3),
    ));
    refused(setup.signing.sign(&[7; 32], &mut Script::bytes(400, 4)));
    refused(
        setup
            .signing
            .public_key()
            .verify(&[7; 32], &setup.signature),
    );
}
