# x509kit: an X.509 certificate reader, built from the specifications

Status (2026-12-04): the certificate reader, typed extension decoders, RFC 4514 display helpers and object identifier table
are built and tested (`ROADMAP.md` M0 to M3, 32 rows `[ok]`); since then M4 to M7 and most of M8 are built too (the profile
lint, the wide arc rendering, the second fixtures and the second-reader differential); open are the Teletex decision, the CI
runs and the crate name (`ROADMAP.md`).

## The idea

The portfolio's Rust crates need to read certificates: `tlskit-der` for display, `certpath` for path validation, `rdpkit`
for its trust adapter. `berkit` reads BER and DER but has no certificate type. The reader began as `berkit/crates/x509read`
(untracked); `x509kit` is its first-party, tracked, hardened successor with typed extensions and display helpers.
**Reads and displays; never decides trust.**

**Owner rules (2026-12-04):** first-party code only, no third-party dependency (path dependencies on first-party siblings are
allowed: `berkit`); `unsafe` forbidden; `no_std` (this crate needs no `alloc` at all); protocol facts only through the
`primarysource` tools.

## Scope

In: the certificate of RFC 5280 §4.1 and Appendix A; a strict-by-default `Policy`; typed names, times (with Unix seconds),
algorithm identifiers, `SubjectPublicKeyInfo`; the extension list and typed decoders for the extensions of RFC 5280 §4.2
(structure only); RFC 4514 and other display helpers, display only; the object identifier table; CRLs (M6); the RFC 5280
updates as rows (RFC 6818, 9549, 9598, 9608, 9925; RFC 9618 is a validator's).

Out: signature verification (the caller, with `tlskit`'s primitives), path validation and name comparison (`certpath`,
RFC 5280 §6 and §7), PEM (`tlskit-der`), certificate requests, private keys, CT and OCSP messages, any policy decision.

## Ladder

M0 spine (matrix, build constraints, sources) -> M1 reader -> M2 extensions -> M3 display and identifiers (all done) -> M4
remaining extensions -> M5 algorithms and keys -> M6 CRL -> M7 names, display and profile lint -> M8 oracles and release.
Each row's dependencies are written in the matrix.

## Design

Borrow, never copy: every returned slice is a subslice of the input. Errors carry berkit's class and an offset, or a named
structural rule. Strict DER by default; three flags for the places real encoders deviate (`docs/notes/policy.md`). Iterators
instead of collections, `core::fmt` instead of strings, fixed tables instead of allocation. Hostile input is a test target
(`docs/notes/robustness.md`).

## Where the specification was not read

`docs/sources.md` lists it: ITU-T X.680 and X.690 could not be read (their index was out of date), so clause numbers ported
from berkit are marked unverified and the behaviour was checked against OpenSSL instead.
