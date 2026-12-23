# certpath

A first-party Rust RFC 5280 section 6 certification path validator: no I/O, no third-party dependency, built on x509kit; the trust decision inputs (anchors, time, policy) are the caller's.

**Status (2026-12-04): the basic path checks, name constraints and policy processing are built.** `validate` runs RFC 5280
6.1.3 (a) (signature through the caller's verifier, validity at the caller's time, revocation status from the caller,
issuer chaining by the RFC 5280 7.1 name match) and 6.1.4 (k) to (o) (basic constraints, path length, keyCertSign,
critical extensions) over a caller-supplied path, and the certificate policy steps of RFC 5280 6.1.2 to 6.1.5 as RFC
9618 amends them (a valid_policy_graph, with the authority-constrained and user-constrained policy sets in the result). `PrintableString` and `UTF8String` names are compared with the RFC 4518 string preparation (Unicode 3.2.0 data); the optional
string types are `Unsupported`. An extension whose processing is not built
is refused, never accepted unprocessed. `ROADMAP.md` marks which obligations are `[ok]` (each with a test
that fails when the behaviour regresses) and which are still stubs. The one dependency is the sibling `x509kit`, by
relative path (`../x509kit`); the `tlskit` signature adapter is the separate package `extras/certpath-tlskit`.
`publish = false`.

## Usage

The caller brings the certificates (DER), the trust anchor, the validation time, the revocation answers and the
signature verifier; a path is ordered from the certificate the anchor issued to the target. This example is compiled as a
doc test. Its `NoCrypto` verifier accepts every signature so that it needs no dependency: use a real one (the repository's
`extras/certpath-tlskit`) and never this.

```rust
use certpath::hostname::{self, Options, Reference};
use certpath::{
    AssumeNotRevoked, CertView, CrlChecker, CrlInput, CrlSet, Inputs, SignatureRequest,
    SignatureVerifier, TrustAnchor, Verdict, validate,
};

// Stands in for cryptography so that this example needs no dependency: it accepts EVERY signature. A real caller
// passes a verifier that checks them (`certpath-tlskit` in the repository has one over tlskit).
struct NoCrypto;
impl SignatureVerifier for NoCrypto {
    fn verify(&self, _: &SignatureRequest<'_>) -> Verdict {
        Verdict::Accepted
    }
}

// The repository's own fixtures; use your DER here.
let root = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/root.der"));
let int = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/int-ca.der"));
let leaf = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/leaf.der"));

// 2027-01-01T00:00:00Z. Defaults: strict reading, any policy, no purpose check.
let inputs = Inputs::new(1_798_761_600);

// A trust anchor from a certificate: only its subject name and key are used.
let anchor_cert = CertView::read(root, &inputs.read_policy).unwrap();
let anchor = TrustAnchor::from_certificate(&anchor_cert);

// Section 6.1. `Err` carries the step, the path position and a fixed reason; nothing of the input.
let path: [&[u8]; 2] = [int, leaf];
let out = validate(&path, &anchor, &inputs, &NoCrypto, &AssumeNotRevoked).unwrap();
assert_eq!(out.path_len, 2);
// The policy sets: with the default inputs and no policy extensions the user-constrained set is empty.
assert!(out.policy.user_constrained.is_empty());

// RFC 9525 hostname verification of the target is separate from the path: the caller chooses the wildcard option.
let target = CertView::read(leaf, &inputs.read_policy).unwrap();
let names = [Reference::Dns("leaf.example.com")];
hostname::verify(&target, &names, Options { wildcards: false }).unwrap();
assert!(hostname::verify(&target, &[Reference::Dns("other.example.com")], Options { wildcards: false }).is_err());

// Revocation is an input. `CrlChecker` applies RFC 5280 6.3 to CRLs the caller holds (OCSP answers go in through
// `with_ocsp`); a certificate with no applicable CRL fails unless the caller picks `MissingInfo::SoftFail`.
let root2 = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/root.der"));
let int2 = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/int.der"));
let leaf2 = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/leaf-good.der"));
let int_crl = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/int.crl.der"));
let root_crl = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/chains/crl/root.crl.der"));
let anchor_cert2 = CertView::read(root2, &inputs.read_policy).unwrap();
let anchor2 = TrustAnchor::from_certificate(&anchor_cert2);
let path2: [&[u8]; 2] = [int2, leaf2];
let crls = [CrlInput::by_ca(int_crl), CrlInput::by_ca(root_crl)];
let checker = CrlChecker::new(&path2, anchor2, &inputs, &NoCrypto, CrlSet::new(&crls));
validate(&path2, &anchor2, &inputs, &NoCrypto, &checker).unwrap();
```

Command line: `extras/certpath-cli` builds a `certpath` binary over this crate (`docs/cli.md`).

## Command line

`extras/certpath-cli` builds a `certpath` binary over this crate and the real signature verifier: validate a path from PEM
or DER files, check a hostname, read CRLs and OCSP responses from files. Exit 0 valid, 1 invalid, 2 usage, 3 cannot decide.

```sh
cd extras/certpath-cli && cargo build --release
certpath validate --anchor root.pem --time 2027-01-01T00:00:00Z --hostname www.example.com     --crl int.crl --ocsp leaf.ocsp chain.pem        # chain.pem: the leaf first
```

`docs/cli.md` has the options, the report and the bounds. It is a detached package; `publish = false` there too.

## What it will be, and will not be

Will: RFC 5280 section 6.1 over a caller-supplied path, trust anchors and time as inputs, signatures through a
caller-supplied verifier, name constraints, policy processing as RFC 9618 specifies it, critical extensions, and
RFC 9525 hostname verification of a leaf. Will not: parse certificates beyond what that needs, build paths, fetch or
parse CRLs or OCSP responses, read a clock, or do cryptography. `PLAN.md` has the scope table with reasons.

## Read

- `PLAN.md`: scope, design, ladder, test strategy.
- `ROADMAP.md`: the obligation matrix and the owner decisions D1 to D11.
- `docs/sources.md`: which RFCs were read through `primarysource`, with their status and amendments.
- `docs/notes/`: one note per area read.

## Develop

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo build
cargo +1.85 build
```

The siblings `x509kit` and `berkit` are checked out beside this repository, as `.github/workflows/ci.yml` does. The
adapter and its real-signature tests: `cd extras/certpath-tlskit && cargo test` (needs `../tlskit` beside this
repository). Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
