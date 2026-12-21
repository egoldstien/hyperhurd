# Packaging the `berkit` crate for crates.io (2026-12-05)

Prepared only. `publish = false` is unchanged in `crates/berkit/Cargo.toml`, nothing was published, no tag was
pushed. The setup steps for the owner are in `docs/publishing.md`; `.github/workflows/release.yml` publishes on a
`v*` tag.

## Manifest

`description`, `license = "Apache-2.0"` (workspace), `readme = "README.md"` (a crate README,
`crates/berkit/README.md`, whose examples are doc-tested through `#[cfg(doctest)]` in `lib.rs`), `repository =
"https://github.com/b1tninja-labs/berkit"`, `keywords` (5: asn1, ber, der, x690, no-std), `categories`
(parser-implementations, encoding, no-std), `rust-version = "1.85"` and `version` (both workspace, 0.1.0),
`include = ["/src/**/*.rs", "/README.md", "/LICENSE", "/Cargo.toml"]` (the leading slash matters: without it
`README.md` also matched `tests/data/real/README.md`, found on the first listing). `crates/berkit/LICENSE` is a copy
of the root `LICENSE`, checked equal by `berkit-cli/tests/cli.rs`.

## `cargo package --list -p berkit` (run with `--allow-dirty`, exit 0)

    .cargo_vcs_info.json  Cargo.lock  Cargo.toml  Cargo.toml.orig  LICENSE  README.md
    src/bitstring.rs boolean.rs error.rs integer.rs length.rs lib.rs null.rs octetstring.rs oid.rs real.rs
        strings.rs tag.rs time.rs tlv.rs tlv/differential.rs tlv/oracle.rs typed.rs

23 files, 224.3 KiB (58.7 KiB compressed). No `corpus/`, no `tests/` (so no `tests/data/real` certificates), no
`docs/`, no `tools/`, no `target/`. `tlv/differential.rs` and `tlv/oracle.rs` ship because they are under `src`; they
are `#[cfg(test)]` modules and are not compiled in a normal build (they read `tests/`, which is not shipped, so the
crate's own test suite cannot be run from the package: that is expected).

## Verified and not verified

- `cargo package --allow-dirty --offline -p berkit` (builds the tarball and compiles the packaged crate, no
  network): succeeded, `berkit-0.1.0.crate` 60,090 octets. It warns that test targets `strings_bits` and
  `strings_time` are ignored because `tests/` is not included: expected.
- `cargo publish --dry-run -p berkit`: **refused by cargo** ("`berkit` cannot be published. `package.publish` must be
  set to `true`"), because `publish = false` is set. It was not removed, not even temporarily, so the registry-side
  checks of a dry run were **not exercised**: name availability, metadata limits (keywords, categories slugs are
  checked by crates.io), the upload size limit (the crate is 60 KiB, far below it) and the README rendering.
- The release workflow has not run: it needs a tag, the `release` environment and a trusted publisher.
- The name is unconfirmed: the manifest comment names `python names.py --crates berkit`.

## Path dependencies

`berkit` has no dependencies of any kind (`[dependencies]`, `[dev-dependencies]` and `[build-dependencies]` are
absent), so nothing converts from `path` to a version and nothing must be published before it. `berkit-cli` depends on
`berkit` by `path = "../berkit"` and stays `publish = false`; if it is ever published it needs
`berkit = { version = "...", path = "../berkit" }` and berkit published first.

## Publish order

1. `berkit` (a leaf). Then the crates that depend on it (the sibling `pemkit`, `x509kit`, `tlskit` family; their
   owners confirm the order). Each crate configures its own trusted publisher with workflow `release.yml`.

## What a first publish still needs

The owner's decision on the name; an API token made and used once by the owner (`docs/publishing.md` step 4);
the trusted publisher and the `release` GitHub environment; a version policy decision (a proposal is in
`docs/publishing.md`); a changelog (none exists); a decision whether `tlv/differential.rs` and `oracle.rs` should
ship; and a look at the README rendering on crates.io. Also open: `ci.yml` pins its actions by floating tag.
