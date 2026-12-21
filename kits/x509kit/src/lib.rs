//! A first-party X.509 certificate and CRL reader with typed extensions (RFC 5280 structures), built on berkit's
//! DER parser. No I/O, no allocation, no third-party dependency.
//!
//! [`read`] calls berkit for identifier and length octets (X.690 10.1), walks the `Certificate` of RFC 5280
//! 4.1 by tag, and returns slices the input already holds. It reads and displays; it does not check a
//! signature, decide trust, compare names or read PEM. [`crl::read_crl`] does the same for a CRL.
//!
//! # Policy: strict by default
//!
//! A [`Policy`] decides the three places where real encoders disagree with DER (an encoded default `version`, a
//! multi-valued RDN out of DER order, an encoded default `critical`) and the limits on depth, length and the
//! number of extensions. [`read`], [`crl::read_crl`] and every decoder without a `_with` suffix use
//! [`Policy::STRICT`], the default: strict DER, every deviation an error (for one extension, `Unparsed`).
//! [`Policy::LENIENT`] accepts all three deviations under the same limits, which is what a display tool wants;
//! pass it to [`read_with`] or [`crl::read_crl_with`]. Neither policy decides trust: the crate never does.
//!
//! # Build constraints
//!
//! - **MSRV 1.85** (edition 2024), built by CI on the 1.85 toolchain; raising it is a recorded decision.
//! - **`no_std`, no allocation.** The library links only `core`: no `alloc`, `Vec` or `String`. Slices are
//!   borrowed from the input, collections are iterators, text is rendered through `core::fmt`. CI builds it for
//!   `thumbv7em-none-eabi` and `thumbv6m-none-eabi`.
//! - **`unsafe` is forbidden**, and the only dependency is the first-party `berkit`.
//!
//! The typed decoders ([`ParsedExtension::decode`], [`extvals`]) return structure only. The [`display`] module
//! renders names and values as text for people: its output is **display only** and is never a comparison key.
//!
//! # Example
//!
//! Read a certificate, walk its extensions, run the profile lint and print the subject as RFC 4514 text:
//!
//! ```
//! # fn unhex(s: &str) -> Vec<u8> {
//! #     (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
//! # }
//! # // The 324 octet Ed25519 certificate of tests/data/ed25519.der.
//! # let der = unhex(concat!(
//! #     "308201403081f3a003020102020108300506032b657030123110300e06035504",
//! #     "030c0745642054657374301e170d3236313230343231353531395a170d333631",
//! #     "3230313231353531395a30123110300e06035504030c0745642054657374302a",
//! #     "300506032b657003210028d6bfbe50043e63239c89a3a746145ace13a2151c00",
//! #     "6f76716312f81f0c27c6a36e306c301d0603551d0e041604147ccac965b21e72",
//! #     "52838f460f8c6fd9e20f694377301f0603551d230418301680147ccac965b21e",
//! #     "7252838f460f8c6fd9e20f694377300f0603551d130101ff040530030101ff30",
//! #     "190603551d1104123010820e65642e6578616d706c652e636f6d300506032b65",
//! #     "70034100da5e72350b281bf5c1ff131c2c701a2b364796611740e2b5fcda5c0a",
//! #     "1bb9a353d16b00e4879c43feac03151752e3435982fd85ba6ab94ac5e1511f11",
//! #     "94478007",
//! # ));
//! use x509kit::display::Rfc4514;
//! use x509kit::profile::{self, Requirement};
//! use x509kit::{Decoded, Extension, GeneralName, Policy};
//!
//! // Strict DER; `x509kit::read_with(&der, &Policy::LENIENT)` accepts the three deviations real encoders make.
//! let cert = x509kit::read(&der)?;
//!
//! // Names print as RFC 4514 text. The text is for people: never compare it, never key a lookup on it.
//! assert_eq!(Rfc4514(cert.tbs.subject).to_string(), "CN=Ed Test");
//! assert_eq!(cert.tbs.validity.not_after.civil().year, 2036);
//!
//! // Every extension is returned with its criticality; `decode` types the ones this crate knows.
//! for extension in &cert.tbs.extensions {
//!     let Extension::Parsed(ext) = extension else { continue };
//!     match ext.decode(&Policy::STRICT)? {
//!         Decoded::BasicConstraints(bc) => assert!(bc.ca && ext.critical),
//!         Decoded::SubjectAltName(names) => {
//!             let dns: Vec<_> = names.iter().collect();
//!             assert_eq!(dns, [GeneralName::DnsName("ed.example.com")]);
//!         }
//!         _ => {}
//!     }
//! }
//!
//! // The optional profile lint reports departures from RFC 5280; it never changes what `read` accepts.
//! // This sample is a CA certificate without a keyUsage extension, which the profile requires of a CA (`Finding::CaWithoutKeyUsage`).
//! let findings = profile::lint(&cert);
//! let musts: Vec<_> = findings
//!     .iter()
//!     .filter(|f| f.requirement() == Requirement::Must)
//!     .map(|f| f.id())
//!     .collect();
//! assert_eq!(musts, ["ca-without-key-usage"]);
//! # Ok::<(), x509kit::Error>(())
//! ```

#![no_std]

// The README's example is compiled and run as a doctest too, so it cannot drift from the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod algorithms_more;
mod cert;
pub mod cnsa2;
pub mod crl;
mod der;
pub mod display;
mod error;
mod ext;
pub mod extvals;
pub mod extvals_more;
mod general_name;
mod keys;
mod name;
pub mod oids;
mod policy;
pub mod pq;
pub mod profile;
mod spki;
mod time;

pub use algorithms_more::{
    DsaParameters, DsaPublicKey, HashAlgorithm, KeyType, MaskGen, MlDsaLevel, Padding, PssParams,
    PssViolation, RawKey, RawKeyKind, RsaPssPublicKey, SignatureAlgorithm, SignatureScheme,
};
pub use berkit::bitstring::BitString;
pub use berkit::oid::{Arc, ObjectIdentifier};
pub use cert::{Certificate, TbsCertificate, Version, read, read_with};
pub use error::{Error, Structure, StructureKind};
pub use ext::{Decoded, Extension, ExtensionIter, Extensions, ParsedExtension};
pub use general_name::{GeneralName, GeneralNameIter, GeneralNames};
pub use keys::{Curve, EcPublicKey, PointForm, RsaPublicKey};
pub use name::{Attribute, AttributeValue, Attributes, Name, Rdn, Rdns};
pub use policy::Policy;
pub use pq::{
    KeyUsageVerdict, MlKemLevel, PqAlgorithm, PqPublicKey, SlhDsaFamily, SlhDsaParams,
    SlhDsaPreHash, SlhDsaSecurity, SlhDsaSpeed,
};
pub use spki::{AlgorithmIdentifier, KeyKind, SubjectPublicKeyInfo};
pub use time::{Civil, Time, TimeKind, Validity, civil_from_days, days_from_civil};
