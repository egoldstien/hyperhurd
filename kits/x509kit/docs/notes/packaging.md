# Packaging

Prepared 2026-12-05. Nothing was published and `publish = false` is unchanged. `cargo publish --dry-run` is refused
by cargo while it is set (`error: x509kit cannot be published. package.publish must be set to true or a non-empty list`),
so the dry run was not run and `publish = false` was not touched, not even temporarily. `cargo package --allow-dirty
--no-verify` is refused too, for the other reason below.

## Manifest fields

`description` (one line, 142 characters), `license = "Apache-2.0"` (the `LICENSE` file is the Apache 2.0 text), `readme`,
`repository = "https://github.com/b1tninja-labs/x509kit"`, `keywords = ["x509", "certificate", "crl", "der", "pki"]` (five),
`categories = ["cryptography", "parser-implementations", "no-std", "encoding"]`, `rust-version = "1.85"`, `version = "0.1.0"`.
**Unverified:** that each category is a slug crates.io currently accepts, and that the keywords are free of other
restrictions; crates.io checks both at publish and nothing here could ask it.

## What ships

`include = ["/src/**", "/README.md", "/LICENSE", "/Cargo.toml"]`. `cargo package --list --allow-dirty` (run in the
worktree after adding `extras/`, the CLI, the notes and the release workflow) prints exactly:

    .cargo_vcs_info.json
    Cargo.lock
    Cargo.toml
    Cargo.toml.orig
    LICENSE
    README.md
    src/algorithms_more.rs  src/cert.rs  src/crl.rs  src/der.rs  src/display.rs  src/error.rs  src/ext.rs
    src/extvals.rs  src/extvals_more.rs  src/general_name.rs  src/keys.rs  src/lib.rs  src/name.rs  src/oids.rs
    src/policy.rs  src/profile.rs  src/spki.rs  src/time.rs

`.cargo_vcs_info.json`, `Cargo.lock` and `Cargo.toml.orig` are added by cargo itself and cannot be excluded by
`include`; `Cargo.lock` lists `berkit` as a path package (no source), which is harmless in a library. Nothing from
`tests/` ships: not `tests/data` (573 KiB of fixtures: OpenSSL `-text` outputs, the generated certificates and CRLs, the
`real/` certificates and the second-reader table), not the tests themselves, not `docs/` (the notes), not `ROADMAP.md`,
`PLAN.md`, `AGENTS.md`, `extras/` (the command line) or `.github/`. The 24 files are about 290 KiB of source.

`cargo package --list` is a step of `.github/workflows/release.yml`. It prints and does not assert; no test pins the list,
so a reader of the list in the release run is the control (unverified by any automated check).

## Path dependencies that must become version dependencies before publishing

`cargo package` refuses a dependency without a version requirement ("all dependencies must have a version requirement
specified when packaging", observed with `cargo package --allow-dirty --no-verify`), so a publish fails until each of
these is changed. Not changed here (keeps the work reversible and the siblings in step). Each may keep its `path` beside
the `version` (`dep = { version = "0.1", path = "../dep" }`): cargo uses the path locally and publishes the version.

| Package | Dependency line today | Becomes | Needs first |
|---|---|---|---|
| `x509kit` (this) | `berkit = { path = "../berkit/crates/berkit" }` | `berkit = "0.1"` (+ path) | `berkit` 0.1.0 on crates.io |
| `certpath` | `berkit = { path = "../berkit/crates/berkit" }`, `x509kit = { path = "../x509kit" }` | versions of both | `berkit`, `x509kit` |
| `tlskit-pki` (member of `tlskit`) | `tlskit = { path = ".." }`, `pemkit = { path = "../../pemkit" }`, `x509kit = { path = "../../x509kit" }` | versions of all three | `tlskit`, `pemkit`, `x509kit` |
| `pemkit` | `berkit = { path = "../berkit/crates/berkit" }` | `berkit = "0.1"` | `berkit` |
| `x509kit-cli` (extras, not published) | `x509kit`, `pemkit`, `berkit` by path | unchanged: it is not part of any release | n/a |

Consumers named by the owner are `certpath` and `tlskit-pki`; `pemkit` is listed because `tlskit-pki` and the CLI need
it and it has the same `berkit` path. `tlskit-pki` also has the `tlskit` path dependency on its own workspace root,
whose publication is `tlskit`'s own decision (`tlskit` ROADMAP D1).

## Publish order

Leaves first, from the path dependencies above (confirmed against the manifests of 2026-12-05, the other repositories'
owners may change theirs):

1. `berkit`
2. `pemkit`, `x509kit` (each needs only `berkit`; either order)
3. `tlskit` (its core has no dependency; its members are published as `cargo publish -p <member>`), then `tlskit-pki`
   (needs `tlskit`, `pemkit`, `x509kit`)
4. `certpath` (needs `berkit`, `x509kit`)

Every published version is permanent (crates.io only yanks), so each step waits for the one before it to appear in the
index. The setup of Trusted Publishing is per crate: `docs/publishing.md`.

## Doc tests and the README

`README.md` and the crate documentation carry the same example; both run as doc tests (`#[cfg(doctest)]` includes the
README), so the packaged README is compiled by `cargo test --doc`. The example embeds its certificate as hexadecimal
(hidden lines), so the doc tests do not read `tests/data` and still pass from the packaged crate, where it is absent.
