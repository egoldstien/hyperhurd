# Crate layout

A single crate: `Cargo.toml`, `src/`, `tests/`, with one sibling path dependency, `berkit` (see
`docs/notes/dependencies.md`). Read `AGENTS.md` first.

## Modules (`src/`)

- `lib.rs`: module declarations and re-exports only.
- `cert.rs`: `read`, `read_with`, `Certificate`, `TbsCertificate`, `Version`.
- `crl.rs`: `read_crl`, `read_crl_with`, `CertificateList`, `TbsCertList`, the lazy `RevokedCertificates`, the CRL and CRL entry extension decoders.
- `policy.rs`: `Policy` (strict by default; the three deviations and the limits).
- `profile.rs`: the optional profile lint (`lint`, `Finding`, `Findings`); the reader never calls it (`docs/notes/profile.md`).
- `name.rs`: `Name`, `Rdn`, `Attribute`, `AttributeValue`, the `SET OF` order check.
- `time.rs`: `Time`, `Validity`, calendar arithmetic.
- `spki.rs`: `AlgorithmIdentifier`, `SubjectPublicKeyInfo` (with the stand-alone `decode`), `KeyKind`.
- `keys.rs`: `RsaPublicKey`, `EcPublicKey`, `Curve`, `PointForm` and the typed key accessors of `SubjectPublicKeyInfo`.
- `algorithms_more.rs`: `HashAlgorithm`, `PssParams`, `SignatureAlgorithm`, `KeyType`, the other named curves, raw (Edwards, Montgomery, ML-DSA) keys, DSA keys, `id-RSASSA-PSS` keys (see `algorithms.md`).
- `ext.rs`: `Extensions`, `Extension`, `ParsedExtension`, `Decoded`, duplicate detection.
- `extvals.rs`: the typed extension values (basicConstraints, keyUsage, extKeyUsage, key identifiers, name
  constraints, policies, CRL distribution points, authority information access).
- `extvals_more.rs`: the later extension decoders (policyMappings, policyConstraints, inhibitAnyPolicy, privateKeyUsagePeriod,
  subjectDirectoryAttributes, noRevAvail), the policy qualifiers (`PolicyQualifierInfo::typed`), `smtp_utf8_mailbox`,
  `AlgorithmIdentifier::is_unsigned`; subjectInfoAccess and freshestCRL reuse the `extvals` types.
- `general_name.rs`: `GeneralName` and `GeneralNames`.
- `oids.rs`: the well-known object identifier table.
- `display.rs`: display-only text (RFC 4514 names and the public escaper, dotted decimal, hex, ISO time).
- `der.rs`, `error.rs`: crate-private helpers and the error types.

## Tests (`tests/`)

Integration tests use only the public API. `tests/common/mod.rs` is a small DER writer for building and breaking
certificates. `tests/data/` holds the fixtures (`docs/notes/oracles.md`). `ext_more.rs` and `ext_more_hostile.rs` test the M4 decoders. `audit.rs` holds the tests that kill the mutants the earlier suites missed (`docs/notes/audit.md`). Ignored stubs for the open rows are in
`crl.rs`, `names_more.rs` and `oracles_more.rs`; `profile.rs` tests the lint. `roadmap_rows.rs`, `nostd.rs` and
`docs_sync.rs` check the matrix, the build constraints and the documentation.

## Extras and the command line

`extras/x509kit-cli` is a detached package (own `[workspace]`, binary `x509kit`; `docs/cli.md`): `src/` holds `args`, `input`, `out`, `render`, `exts`, `dump`, `crlcmd`, `lintcmd`, `namescmd` and `run` in `lib.rs`; `tests/` holds `golden`, `oracle`, `hostile` and `usage` with the golden files in `tests/golden/`. It reads the core's `tests/data` fixtures by relative path. `docs/publishing.md` and `docs/notes/packaging.md` prepare the crates.io release (nothing is published).

## Notes (`docs/notes/`)

- `audit.md`: the mutation audit of all of `src` (`tests/audit.rs`), the survivors, the equivalents and the second reader of the OID table.
- `algorithms.md`: the algorithm identifiers, named curves, PSS parameters and the parameter rules per algorithm, with what is unverified.
- `crl.md`: what the CRL reader checks, how its work is bounded, and what it leaves to a validator.
- `dependencies.md`: the sibling `berkit` checkout and why the manifest path looks the way it does.
- `extensions.md`: how the extension decoders are shaped and what they leave to a validator.
- `keys.md`: the stand-alone SPKI reader, the RSA and EC key accessors and the RFC 4514 escaper added for the `tlskit-pki` adapter.
- `pq.md` and `mutations-pq.md`: the post-quantum keys and identifiers and the mutants that checked them.
- `mutations.md`: the mutants applied to prove the tests can fail, and the survivors.
- `ci.md`: the CI run recorded for the MSRV and `no_std` row, with its URL, commit and jobs, and what the record does not show.
- `mutations-profile-bounds.md`: the mutants applied to the `ub-*` size findings and the named-bit-list findings of the profile lint, and to the opt-in Latin-1 Teletex rendering.
- `mutations-profile.md`: the mutants applied to the profile lint and to the wide arc rendering, and what killed them.
- `mutations-cli.md`: the mutants applied to the command line's logic and what killed them.
- `packaging.md`: what `cargo package` ships, the path dependencies that must become version dependencies and the publish order.
- `names.md`: names, the SET OF decision, the RFC 4514 renderer, wide arcs and what is known about TeletexString.
- `oracles.md`: every fixture, how it was made, and what the OpenSSL comparison showed.
- `policy.md`: the three policy flags and the limits.
- `profile.md`: the profile lint: what was read, each rule and its section, what it leaves out.
- `porting.md`: the history of intent of `x509read`, and what changed on the way.
- `robustness.md`: the hostile-input sweeps and the bounds.
- `roadmap-rows.md`: what the matrix check reads.
- `time.md`: validity arithmetic.

Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

## Post-quantum (2026-12-06)

- `pq.rs`: `PqAlgorithm`, `PqPublicKey`, `MlKemLevel`, the SLH-DSA parameter types, the identifier table (`pq::TABLE`), `SubjectPublicKeyInfo::pq_public_key`, the key usage rule (`key_usage_verdict`). `docs/notes/pq.md`.
- `cnsa2.rs`: `lint_cnsa2`, the opt-in lint for the CNSA 2.0 certificate profile (an Internet-Draft). `tests/pq.rs` and `tests/cnsa2.rs`; fixtures in `tests/data/pq`.
- `docs/notes/pq.md` and `docs/notes/mutations-pq.md`: the decisions and the mutants of the post-quantum work.
