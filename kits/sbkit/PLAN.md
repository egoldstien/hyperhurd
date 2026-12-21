# sbkit plan

Written 2026-12-04 at the owner's request. Nothing beyond the scaffold exists. The stack layout and layering rule are in
`../diskkit/PLAN.md`.

## Scope

Pure computation over data the caller supplies: given a PE image (read by `pekit`), the Secure Boot databases (read by
`efikit`: PK, KEK, db, dbx and their entries) and optionally SBAT revocation data, decide whether the image would be
allowed and say why: which signature, which certificate or hash entry matched, which revocation entry hit, which step
refused. It models the policy the UEFI specification describes; it does not claim to reproduce any one firmware's
behaviour, and says where firmware differs when a source records it.

## Boundaries

- It reads no file, variable store or firmware. `efikit` parses the databases and never verifies; `pekit` computes the
  Authenticode digest and extracts the signature blob and never verifies PKCS #7. This crate is where those meet.
- Certificate-chain and PKCS #7 verification belong to the workspace's `signeddata`, `x509kit` and `pkix`. Whether
  `sbkit` depends on them (as Rust crates or through a thin trait it defines and the caller implements) is an owner
  decision, listed below; the default is the trait, so this crate keeps no third-party or sibling dependency.

## Name (checked 2026-12-04)

`sbkit` is free on crates.io, PyPI and npm and under the org and in `D:\code`. Trademarks not checked.
`publish = false` stays.

## Owner decisions

1. Trait seam (recommended) versus a path dependency on the verification crates.
2. Whether SBAT evaluation lives here or in `bootkit` (recommended here: it is a revocation decision, not a
   description).

## Ladder

M0 read the UEFI chapters on image authentication and Secure Boot and the SBAT document, write `docs/sources.md` and
`ROADMAP.md`. Rows that need only text first: hash lookups in `dbx`, `EFI_CERT_X509_SHA*` revocation entries, SBAT
generation comparison. Signature and chain rows wait on decision 1.
