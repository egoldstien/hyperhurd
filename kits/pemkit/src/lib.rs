//! PEM (RFC 7468) and private-key container reading and writing, first-party, `no_std` plus `alloc`, `unsafe`
//! forbidden, no I/O and no third-party dependency. The one dependency is the sibling crate `berkit` (ASN.1 BER
//! and DER), by path.
//!
//! `pemkit` returns **neutral typed structs** ([`key::RsaPrivate`], [`key::EcPrivate`], [`key::CurvePrivate`] for
//! the RFC 8410 Edwards and Montgomery keys, [`key::OtherPrivate`]) of
//! big-endian octets. It does no cryptography and does not depend on any crypto crate: turning a key into a
//! signing object, checking `p * q = n` or a scalar's range, and decrypting an encrypted key are the caller's.
//!
//! | Module | What |
//! |---|---|
//! | [`base64`], [`pem`], [`label`] | strict base64 and RFC 7468 text, many blocks per text, decode and encode, labels |
//! | [`pq`] | ML-DSA, ML-KEM and SLH-DSA private keys (RFC 9881, 9935, 9909) as [`PrivateKey::Pq`]: seed, expanded or both |
//! | [`key`] | PKCS #8, PKCS #1 and SEC1 private keys into neutral structs; strict DER by default, BER on request |
//! | [`mod@write`] | the same containers back to DER and PEM |
//! | [`spki`] | the stand-alone `SubjectPublicKeyInfo` (`PUBLIC KEY`) and bare `RSAPublicKey` as neutral pieces, parsed and written; typed key interpretation is `x509kit`'s |
//! | [`oids`] | the object identifiers used, as DER contents, with the RFC arcs they were checked against |
//! | [`zeroize`] | best-effort wiping and the [`zeroize::Secret`] buffer |
//! | [`der`] | the berkit types in this crate's signatures ([`DerError`], `ErrorClass`, `Mode`), re-exported so a consumer needs no direct berkit dependency |
//! | [`error`] | typed errors that never carry input octets |
//!
//! # `no_std` and the minimum Rust version
//!
//! The crate is `#![no_std]` and uses `alloc`; it never names `std`, so it builds for targets with no operating system
//! (CI builds it for `thumbv7em-none-eabi` and `x86_64-unknown-none`). The minimum supported Rust version is 1.85
//! (edition 2024), tested by a CI job; raising it is announced, never silent (`docs/msrv.md`). `unsafe` is forbidden.
//!
//! # Example
//!
//! Write a PKCS #8 key as PEM, decode the PEM block, read the key back:
//!
//! ```
//! use pemkit::oids::CurveKind;
//! use pemkit::{CurvePrivate, PrivateKey, key, pem, write};
//!
//! let key = PrivateKey::Curve(CurvePrivate {
//!     kind: CurveKind::Ed25519,
//!     private_key: vec![7; 32],
//!     public_key: None,
//! });
//! let text = write::pkcs8_pem(&key).unwrap();
//! let block = pem::parse_one(&text).unwrap();
//! assert_eq!(block.label, "PRIVATE KEY");
//! match key::parse_pkcs8(&block.data, key::Encoding::Der).unwrap() {
//!     PrivateKey::Curve(k) => assert_eq!(k.kind, CurveKind::Ed25519),
//!     other => panic!("unexpected key: {other:?}"),
//! }
//! ```
//!
//! Encrypted private keys are refused ([`KeyError::Encrypted`]); see `ROADMAP.md` for the open decryption row.
//!
//! ```
//! let text = pemkit::pem::encode("CERTIFICATE", &[0x30, 0x00]).unwrap();
//! let block = pemkit::pem::parse_one(&text).unwrap();
//! assert_eq!(block.label, "CERTIFICATE");
//! assert_eq!(block.data, [0x30, 0x00]);
//! ```

#![no_std]

extern crate alloc;

// The README's example is compiled as a doc test too, so it cannot drift from the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod base64;
pub mod der;
pub mod error;
pub mod key;
pub mod label;
pub mod oids;
pub mod pem;
pub mod pq;
pub mod spki;
pub mod write;
pub mod zeroize;

pub use der::Error as DerError;
pub use error::{KeyError, PemError};
pub use key::{CurvePrivate, EcPrivate, Encoding, OtherPrivate, PrivateKey, RsaPrivate};
pub use label::Label;
pub use pq::PqPrivate;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}
