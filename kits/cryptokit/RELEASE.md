# Releasing cryptokit

This is the checklist for 0.2.0. Nothing here has been done: the version in `Cargo.toml` is still 0.1.0, no tag exists for
0.2.0 and `CHANGELOG.md` holds the draft under "Unreleased". `Cargo.toml` has no `publish = false` now and 0.1.0 is
recorded as published in the README; this file does not revisit the name decision.

## What `release.yml` does

`.github/workflows/release.yml` runs only when a tag matching `v*` is pushed, with a read-only token.

1. **verify** (ubuntu, stable Rust):
   1. the tag must be `v` plus the version `cargo metadata` reports for `cryptokit` (`refs/tags/v0.2.0` for 0.2.0);
   2. `cargo fmt --check`;
   3. `cargo clippy --all-targets --all-features -- -D warnings`;
   4. `cargo test --all-features`;
   5. `cargo doc --no-deps --all-features` with `RUSTDOCFLAGS=-D warnings`;
   6. `cargo package --list` (prints what would be uploaded; it does not build the package).
2. **publish**, only if verify passed: job in the GitHub environment `release` (configure required reviewers there if a human
   approval is wanted), `id-token: write`, the crates.io Trusted Publishing action exchanges the OIDC token for a short-lived
   registry token, then `cargo publish`. No token is stored in the repository.

What it does **not** run: the MSRV job, every feature alone, `cargo build --no-default-features`, Miri, mutation testing and the
Wycheproof drift check. Those are in `ci.yml` and the weekly workflows, so look at them on the commit you tag.

## Before tagging

All of these must be true on the commit that will carry the tag.

- [ ] `ci.yml` is green on that commit: stable, 1.85, every feature alone, `--no-default-features`.
- [ ] Locally, from a clean target directory: `cargo fmt --check`; `cargo clippy --all-targets --all-features -- -D warnings`;
      `cargo test --all-features`; `cargo test`; `cargo +1.85 test --all-features`;
      `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`; `cargo build --no-default-features`.
- [ ] The doc tests ran (`cargo test --doc --all-features`): they are part of `cargo test` and carry the examples of the
      README claims.
- [ ] `python tools/feature_matrix.py --check` passes (also `tests/feature_matrix.rs`): the table in `src/lib.rs` matches
      `Cargo.toml`.
- [ ] The weekly runs (`assurance-mutation.yml`, `assurance-miri.yml`, `wycheproof-drift.yml`) have a recent green or triaged
      result; new tests too slow for Miri are skipped in its filter, not left to time out.
- [ ] `Cargo.toml` `version` is `0.2.0`, `Cargo.lock` (tracked) agrees, and the version in `README.md` and the
      dependency snippet in `docs/guide.md` say `0.2`.
- [ ] `CHANGELOG.md`: the "Unreleased" section is renamed `## 0.2.0 - <date>` (a deliberate heading change: run the commit with
      `PROJECTHUB_ALLOW_HEADING_LOSS=1`), a new empty "Unreleased" is added above it, and the dated line of 0.1.0 is untouched.
- [ ] `cargo package --list` shows only `src/**`, `README.md`, `LICENSE` and `Cargo.toml` (the `include` list); `docs/` and
      `tests/` are not packaged, so no source file may `include_str!` them and no rustdoc may link a path under `docs/` as a
      working hyperlink (they are plain code in the docs).
- [ ] `cargo package` (the real build from the packaged files) succeeds; `cargo publish --dry-run` succeeds.
- [ ] `docs/msrv.md`, `clippy.toml` and CI agree on 1.85, and no dependency was added (`tests/smoke.rs`).
- [ ] The claims are true: nothing says "FIPS validated" (`grep -ri "fips validated\|fips-validated\|fips 140-3 validated"`
      finds only the sentences that say the opposite).
- [ ] Downstream (below) has been built against the commit.
- [ ] A tag, from the commit above: `git tag -s v0.2.0` and `git push origin v0.2.0`. A tag is public and `cargo publish` cannot
      be undone (a version can only be yanked), so this is the owner's step.

## Breaking changes since 0.1.0

Collected from the changelog; the semver-relevant items for a downstream crate:

| Change | What breaks | What to do |
|---|---|---|
| `rsa::HashAlg`, `policy::Alg`, `policy::Curve`, `policy::HashId`, `policy::Policy`, `Error` are `#[non_exhaustive]` and gained variants or fields | an exhaustive `match`, or a struct literal of `Policy` | add a wildcard arm; build a `Policy` from a profile (`Policy::PERMISSIVE`) and set fields |
| `rsa::HashAlg` gained `Md5`, `Sha224`, `Sha512_224`, `Sha512_256`, `Md2`, `Sha3_*`, `Shake128`, `Shake256` | a caller's `RsaHasher` that answers only the old names returns nothing for the new ones | answer the new names, or leave them unanswered and accept the refusal; `RsaHasher::xof` is new with the default `None` |
| the policy bit sets widened from `u32` to `u128` (the field is private) | code that built a set from a raw integer | use the set's methods and constants |
| the RSA size floors are gone from `RsaPublicKey::new` (no 1024-bit floor, no 256-bit exponent ceiling); `MIN_MODULUS_BITS` and `MAX_EXPONENT_BITS` are not enforced | a caller that relied on the plain function to refuse a weak key now accepts it | call the `*_under_policy` function, or `RsaPublicKey::new_under_policy`, with `Policy::FIPS` or your own |
| `Policy::FIPS.curves` is P-224, P-256, P-384 and P-521 (it was every curve); `Policy::FIPS` refuses the legacy and new algorithms | a profile check that passed now refuses | none, this is the intended meaning; read `docs/notes/policy.md` |
| `Error` has `Policy` and `Fips`; `mlkem::MlKemError` has `Fips` under `fips-mode` and is **not** `non_exhaustive` | with `fips-mode` on anywhere in the build (features unify), an exhaustive match on `MlKemError` fails to compile | add the arm; `tlskit` converts and does not match |
| `gcm` takes any IV of one octet or more and tags of 4, 8 and 12 to 16 octets | none to compile; inputs that were refused are now accepted | a caller that wanted the old refusal checks lengths itself or uses a policy; `Aead` still reports 12 and 16 |
| `cbc` is compiled for `aes` or `des` or the other ciphers | none (wider) | |
| `hash::MAX_BLOCK_LEN` is 144 | a caller's stack buffer sized by it grows | recompile |
| `selftest::TESTS` has more entries (and `selftest::Test` more variants) | a test that hard-codes the count | use `TESTS.len()` |
| `Ed25519` and `Ed448`, and many features, are new | none | the feature list in `src/lib.rs` is the inventory; `default` now includes every new non-legacy feature |

`default` grew with every new non-legacy primitive. A downstream crate that took `default-features = true` and wants the 0.1.0
build size should name its features (the matrix in the crate documentation lists them). The legacy features are in `full`
only.

## Migration for downstream crates

These notes are advice written from this crate's side. The downstream projects were not built against this draft.

- **tlskit.** It re-exports the primitive paths of its 0.1.0 (`tests/api_paths.rs::paths_of_tlskit_0_1_exist` keeps them).
  Check: any exhaustive `match` on `cryptokit::Error`, `rsa::HashAlg` or `MlKemError`; an `RsaHasher` implementation (answer the
  new hash names, or return an empty digest for them); a hand-built `Policy`; and a build that turns on `fips-mode` or `full`
  (it changes `MlKemError`). tlskit reads cryptokit's `src/` including unit tests, so file renames break it (`AGENTS.md`).
- **sshkit.** Same `match` checks; for the group exchange use `dh::gex` and `dh::PeerCheck`; the hybrid methods
  (`mlkem768x25519-sha256`, ...) are in `hybrid`, and `sntrup761x25519-sha512` is not built.
- **dnskit.** RSA keys of 512 bits and exponents of any size now parse through `RsaPublicKey::new` (RFC 5702, RFC 3110);
  if dnskit wants a floor it must pass a `Policy`. DSA (`dsa`, `dsa::dns`), GOST (`streebog`, `gost3410`, `gost341194`),
  ECDSA over P-224 and the compressed and bare `X || Y` point forms are new. DSA and GOST 34.11-94 are legacy features.
- **rdpkit and the pkix family.** `rdpsec` and `ntlm` are legacy features in `full`; RC4 is the caller's, through
  `streamcipher::StreamCipher`.

For every downstream crate: replace a path dependency or pinned git revision with `cryptokit = "0.2"` only after the tag exists
on crates.io; build with `--all-features` and without default features; then run the crate's own tests.

## After publishing

- Check the crates.io page and `docs.rs`: the docs build with default features, so the feature table in the crate
  documentation is how a reader finds the rest (`[package.metadata.docs.rs]` could set `all-features`, which is a
  decision for the owner; this draft does not change `Cargo.toml`).
- Do not delete the tag. If a published version is wrong, yank it and release a patch.
