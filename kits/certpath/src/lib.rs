//! A first-party Rust RFC 5280 section 6 certification path validator: no I/O, no third-party dependency, built on
//! x509kit; the trust decision inputs (anchors, time, policy) are the caller's.
//!
//! Status: milestones M1 to M7. [`validate`] runs the basic path checks of RFC 5280 6.1.3 (a) and 6.1.4
//! (k), (l), (m), (n), (o), 6.1.5 (f) over a path the caller supplies: signature (through the caller's
//! [`SignatureVerifier`]), validity at the caller's time, revocation status (the caller's [`RevocationStatus`], or [`CrlChecker`], which applies RFC 5280 6.3 to CRLs the caller supplies),
//! issuer chaining by the RFC 5280 7.1 name match, basic constraints, path length, key usage and critical
//! extensions. Name constraints (RFC 5280 4.2.1.10, 6.1.3 (b), (c), 6.1.4 (g)) are processed by
//! [`name_constraints`]. Policy processing (6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j), 6.1.5 (a), (b), (g)) is
//! built as RFC 9618 amends it, see [`policy`]: the result carries the authority-constrained and user-constrained
//! policy sets. An anchor may also be an RFC 5914 `TrustAnchorInfo` ([`trust_anchor_info`]), whose controls are always enforced, and the opt-in strict profile ([`profile`]) refuses or warns by x509kit's profile lint. Hostname verification (RFC 9525 section 6 against a leaf's `subjectAltName`) is [`hostname`], independent
//! of path validation. `ROADMAP.md` is the authority on what is built.
//!
//! # Using it
//!
//! The caller brings the certificates (DER), the trust anchor, the validation time (seconds since the epoch: no clock is
//! read here), the revocation answers and the signature verifier. A path is ordered from the certificate the anchor
//! issued to the target; the anchor itself is not part of it.
//!
//! ```
//! use certpath::hostname::{self, Options, Reference};
//! use certpath::{
//!     AssumeNotRevoked, CertView, CrlChecker, CrlInput, CrlSet, Inputs, SignatureRequest,
//!     SignatureVerifier, TrustAnchor, Verdict, validate,
//! };
//!
//! // Stands in for cryptography so that this example needs no dependency: it accepts EVERY signature. A real caller
//! // passes a verifier that checks them (`certpath-tlskit` in the repository has one over tlskit).
//! struct NoCrypto;
//! impl SignatureVerifier for NoCrypto {
//!     fn verify(&self, _: &SignatureRequest<'_>) -> Verdict {
//!         Verdict::Accepted
//!     }
//! }
//!
//! // The repository's own fixtures; use your DER here.
//! let root = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/root.der"));
//! let int = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/int-ca.der"));
//! let leaf = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/leaf.der"));
//!
//! // 2027-01-01T00:00:00Z. Defaults: strict reading, any policy, no purpose check.
//! let inputs = Inputs::new(1_798_761_600);
//!
//! // A trust anchor from a certificate: only its subject name and key are used.
//! let anchor_cert = CertView::read(root, &inputs.read_policy).unwrap();
//! let anchor = TrustAnchor::from_certificate(&anchor_cert);
//!
//! // Section 6.1. `Err` carries the step, the path position and a fixed reason; nothing of the input.
//! let path: [&[u8]; 2] = [int, leaf];
//! let out = validate(&path, &anchor, &inputs, &NoCrypto, &AssumeNotRevoked).unwrap();
//! assert_eq!(out.path_len, 2);
//! // The policy sets: with the default inputs and no policy extensions the user-constrained set is empty.
//! assert!(out.policy.user_constrained.is_empty());
//!
//! // RFC 9525 hostname verification of the target is separate from the path: the caller chooses the wildcard option.
//! let target = CertView::read(leaf, &inputs.read_policy).unwrap();
//! let names = [Reference::Dns("leaf.example.com")];
//! hostname::verify(&target, &names, Options { wildcards: false }).unwrap();
//! assert!(hostname::verify(&target, &[Reference::Dns("other.example.com")], Options { wildcards: false }).is_err());
//!
//! // Revocation is an input. `CrlChecker` applies RFC 5280 6.3 to CRLs the caller holds (OCSP answers go in through
//! // `with_ocsp`); a certificate with no applicable CRL fails unless the caller picks `MissingInfo::SoftFail`.
//! let root2 = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/root.der"));
//! let int2 = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/int.der"));
//! let leaf2 = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/leaf-good.der"));
//! let int_crl = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/int.crl.der"));
//! let root_crl = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/root.crl.der"));
//! let anchor_cert2 = CertView::read(root2, &inputs.read_policy).unwrap();
//! let anchor2 = TrustAnchor::from_certificate(&anchor_cert2);
//! let path2: [&[u8]; 2] = [int2, leaf2];
//! let crls = [CrlInput::by_ca(int_crl), CrlInput::by_ca(root_crl)];
//! let checker = CrlChecker::new(&path2, anchor2, &inputs, &NoCrypto, CrlSet::new(&crls));
//! validate(&path2, &anchor2, &inputs, &NoCrypto, &checker).unwrap();
//! ```
//!
//! # The signature verifier is the caller's
//!
//! This crate hashes nothing and does no arithmetic. Every signature goes to the [`SignatureVerifier`] the caller
//! passes, and the caller's answer is final: a verifier that returns [`Verdict::Accepted`] for everything (as the
//! example above does, to stay dependency free) makes every path "valid". The repository's `extras/certpath-tlskit`
//! package is the real one, over `tlskit::sigverify`: RSA PKCS#1 and ECDSA with SHA-256, SHA-384 and SHA-512 (and
//! SHA-1 only when asked for); it answers [`Verdict::Unsupported`] for the rest (RSASSA-PSS, `EdDSA`, DSA), which fails
//! the path distinctly from a signature that does not verify. The OCSP checker ([`ocsp`]) likewise takes the
//! caller's digests.
//!
//! # What is and is not claimed
//!
//! Claimed: RFC 5280 section 6.1 (with RFC 9618 for policy, RFC 9549 and RFC 9598 for names, RFC 9608, RFC 9925 and
//! RFC 10007 where they amend it), the section 6.3 CRL checks, RFC 6960 response checking, RFC 9525 hostname
//! verification and RFC 5914 trust anchor formats, statement by statement in `docs/compliance/*.tsv` (as of
//! 2026-12-05: of 344 RFC 5280 statements 208 are tested `ok` and 16 `partial`, none `open`, the other 120 do not bind a
//! validator or need I/O; RFC 9525 18 `ok` of 34; RFC 6960 33 `ok` and 3 `partial` of 46). Evidence is NIST PKITS,
//! x509-limbo, the RFC 5280 appendix C certificates, Wycheproof vectors for the adapter and the crate's own
//! constructed paths. **No third-party validator was run alongside it as a peer, so interoperability is not
//! claimed**; the OpenSSL runs in `docs/notes/oracles.md` are one-off oracles on generated chains.
//!
//! Path building is [`path_build`]: a pure search (RFC 4158, depth first with backtracking, a work budget) over a pool
//! of untrusted certificates that hands each candidate path to the caller's validation; [`validate`] itself still takes the
//! path in order and decides nothing about where it came from.
//!
//! Not claimed, and not built: certificate stores, fetching certificates, CRLs or OCSP responses (the separate package
//! `extras/certpath-fetch`), parsing beyond what validation reads, reading a clock,
//! cryptography. A path that carries an extension whose processing is not built is refused, never accepted. The strict
//! profile is opt-in because RFC 5280 6.1 asks a validator for none of it.
//!
//! # Build
//!
//! The crate is `#![no_std]` with `alloc`, `unsafe` is forbidden, and the minimum supported Rust version is 1.85
//! (edition 2024). The only dependencies are the first-party siblings `x509kit` and `berkit`.
//!

#![no_std]

extern crate alloc;

// The README example is a doc test too.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod algorithm_profile;
pub mod anchor;
pub mod basic;
pub mod chain;
pub mod critical;
pub mod crl;
pub mod crl_select;
pub mod hostname;
pub mod inputs;
pub mod name_constraints;
pub mod names;
pub mod ocsp;
pub mod path_build;
pub mod policy;
pub mod profile;
pub mod reader;
pub mod result;
pub mod revocation;
pub mod sig;
pub mod trust_anchor_info;
pub mod usage;
pub mod validity;

pub use algorithm_profile::AlgorithmProfile;
pub use anchor::TrustAnchor;
pub use crl::{Assessment, Cause, CrlChecker, CrlInput, CrlSet};
pub use inputs::{AnchorConstraints, Inputs, NameInputs, PathState, Purpose};
pub use names::{NameOptions, TeletexMapping};
pub use reader::{CertView, LookupError};
pub use result::{Error, Output, Reason, Step, validate};
pub use revocation::{
    AssumeNotRevoked, MissingInfo, OcspRecord, OcspStatus, RevocationStatus, Status,
};
pub use sig::{SignatureRequest, SignatureVerifier, Verdict, WorkingKey};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "certpath");
    }
}
