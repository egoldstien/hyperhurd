//! The tlskit adapter over `pemkit` and `x509kit`. First-party only, no crates.io dependency, `unsafe`
//! forbidden.
//!
//! The certificate-key and pin code lives in the core, behind its `pki` feature, which this crate turns on:
//! [`tlskit::spki`] and [`tlskit::pin`]. They are re-exported here as [`spki`] and [`pin`].
//!
//! This crate is **not a certificate validator** and holds no parser of its own. PEM text, base64 and the
//! PKCS#8, PKCS#1 and SEC1 containers are read by `pemkit` into neutral structs; the certificate is read by
//! `x509kit`; the primitives are tlskit's. What is built here is the join:
//!
//! | Module | What |
//! |---|---|
//! | [`pem`] | pemkit's RFC 7468 reader, re-exported so a tool needs no second dependency |
//! | [`key`] | pemkit's neutral private keys into tlskit's key types, with the arithmetic checks pemkit leaves out; encrypted keys refused |
//! | [`pin`] | [`tlskit::pin`]: an [`tlskit::auth::Authenticator`] that pins the leaf's public key and verifies the handshake signature under it |
//! | [`spki`] | [`tlskit::spki`] with this crate's errors: an x509kit `SubjectPublicKeyInfo` into [`tlskit::sigverify::PublicKeyMaterial`], SHA-256 fingerprints and pins |
//! | [`summary`] | a certificate summary for display from x509kit's typed accessors, **never a trust decision** |
//!
//! ```
//! let text = tlskit_pki::pem::encode("CERTIFICATE", &[0x30, 0x00]).unwrap();
//! let block = tlskit_pki::pem::parse_one(&text).unwrap();
//! assert_eq!(block.label, "CERTIFICATE");
//! assert_eq!(block.data, [0x30, 0x00]);
//! ```

pub mod error;
pub mod key;
pub use pemkit::pem;
pub use tlskit::pin;
pub mod spki;
pub mod summary;

pub use error::{Error, Result};

/// Compiles the code blocks of `README.md` under `cargo test --doc`; not part of the library.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
#[allow(dead_code)]
struct ReadmeDoctests;
