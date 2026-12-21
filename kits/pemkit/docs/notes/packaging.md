# Packaging for crates.io (prepared 2026-12-05, nothing published)

Prepared on the owner's request ("prepare for their initial mvp"). `publish = false` is **unchanged** in every manifest, no
`cargo publish` was run (not even `--dry-run` could run: see below), and no tag was pushed. `docs/publishing.md` has the
Trusted Publishing setup and `.github/workflows/release.yml` the release workflow.

## The core package (`pemkit`)

`Cargo.toml` now carries `description` (one line, 131 characters), `license = "Apache-2.0"`, `readme`, `repository =
"https://github.com/b1tninja-labs/pemkit"`, `keywords` (`pem`, `pkcs8`, `pkcs1`, `sec1`, `no-std`: five), `categories`
(`encoding`, `cryptography`, `no-std`), `rust-version = "1.85"` and

    include = ["src/**/*.rs", "README.md", "LICENSE", "Cargo.toml"]

The category slugs and keyword rules were taken from the crates.io manifest rules as remembered (not re-read this session):
**unverified** until `cargo publish --dry-run` or the crates.io page confirms them.

`cargo package --list --allow-dirty` (run in the worktree; the first three are cargo's own additions):

    .cargo_vcs_info.json
    Cargo.lock
    Cargo.toml
    Cargo.toml.orig
    LICENSE
    README.md
    src/base64.rs  src/der.rs  src/error.rs  src/key.rs  src/label.rs  src/lib.rs
    src/oids.rs  src/pem.rs  src/spki.rs  src/write.rs  src/zeroize.rs

That is the library, the README, the licence and the manifests. **No `tests/`** (the fixtures there are throwaway private keys
and encrypted keys, the vectors the suite uses), no `extras/`, no `docs/`, no `ROADMAP.md`/`PLAN.md`/`AGENTS.md`, no `.github`,
no `rust-toolchain.toml`. Before the change the list also held every `tests/data/*.pem`, the whole `tests/` directory, the notes, the workflows and `AGENTS.md`.
`Cargo.lock` is added by cargo for the package and holds only `berkit` and `pemkit`.

Consequence: the packaged crate has no tests, so `cargo test` on the unpacked crate runs only the doc tests (the README example
and the crate-level example, which need no fixture). The suite runs from the repository, as CI does.

`cargo publish --dry-run --allow-dirty` and `cargo package --no-verify` both **refuse**, for two independent reasons, and
`publish = false` was not touched to get past the first:

    error: `pemkit` cannot be published.
    `package.publish` must be set to `true` or a non-empty list in Cargo.toml to publish.
    all dependencies must have a version requirement specified when packaging.
    dependency `berkit` does not specify a version

So the packaged build (what crates.io compiles) was **not** verified; only the file list was.

## Path dependencies that must become version dependencies

| Package | Path dependency now | Becomes | Needs first |
|---|---|---|---|
| `pemkit` (core) | `berkit = { path = "../berkit/crates/berkit" }` | `berkit = "<version>"` | `berkit` published |
| `extras/pemkit-crypt` | `pemkit` (`../..`), `tlskit` (`../../../tlskit`), `berkit` | versions | `pemkit`, `tlskit` and `berkit` published |
| `extras/pemkit-cli` | `pemkit` (`../..`), `pemkit-crypt` (`../pemkit-crypt`), `tlskit` | versions | `pemkit`, `pemkit-crypt`, `tlskit` published |
| `tlskit-pki` (in the tlskit repository) | `tlskit`, `pemkit` (`../../pemkit`), `x509kit` | versions | `pemkit`, `x509kit` (and `tlskit`) published |
| `x509kit` | `berkit` | version | `berkit` published |

Also: a path may stay beside the version (`{ version = "0.1", path = "..." }`, cargo drops the path when packaging), which
keeps the sibling checkout workflow. Every dependency crate must have `publish` enabled (`berkit` and `tlskit` are `publish =
false` today, each pending its own name check). The core `tlskit` has no dependency at all.

An extra that depends on `tlskit` cannot be published before `tlskit`; `pemkit-crypt` and `pemkit-cli` are also detached
packages with their own `[workspace]` table, `publish = false`, and are **not** published by `release.yml` (it builds the core
only). Whether they are ever published is an owner decision (ROADMAP D7).

## Publish order

1. `berkit` (no dependencies).
2. `pemkit` (after changing its `berkit` dependency); `tlskit` core (no dependencies) can go at any point before step 4.
3. `x509kit` (needs `berkit`).
4. `tlskit-io`, then `tlskit-pki` (needs `tlskit`, `pemkit`, `x509kit`), then `tlskit-cli` (needs `tlskit-io`, `tlskit-pki`).
5. `pemkit-crypt` (needs `pemkit`, `tlskit`, `berkit`), then `pemkit-cli` (needs `pemkit`, `pemkit-crypt`, `tlskit`), if the owner
   wants them published at all.

Steps 3 and 4 are from the manifests read on 2026-12-05 (`tlskit-pki`: `tlskit`, `pemkit`, `x509kit`; `tlskit-cli`: `tlskit`,
`tlskit-io`, `tlskit-pki`; `x509kit`: `berkit`); the owning sessions confirm them.

## The CLI package (`extras/pemkit-cli`)

`include = ["src/**/*.rs", "Cargo.toml"]`. `cargo package --list --allow-dirty` in the package:

    .cargo_vcs_info.json  Cargo.lock  Cargo.toml  Cargo.toml.orig
    src/args.rs  src/check.rs  src/convert.rs  src/decrypt.rs  src/describe.rs  src/fingerprint.rs
    src/input.rs  src/inspect.rs  src/io.rs  src/lib.rs  src/main.rs

No test, no fixture, no key. `release.yml` does not publish it.
