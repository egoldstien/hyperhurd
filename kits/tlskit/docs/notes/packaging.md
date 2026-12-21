# Packaging (branch `mvp`, 2026-12-05)

Nothing is published and nothing here publishes: `publish = false` is untouched in `[workspace.package]` (and so in
every member), the name is not cleared (`ROADMAP.md` D1), `cargo publish` was run only as `--dry-run` and refused. This
note records what each package would contain, what has to change before a release and in which order. Owner request,
relayed 2026-12-05: prepare for the first MVP release (documents, polish, command line).

## Manifest fields

| Package | `description` (under 160) | `keywords` | `categories` | `readme` | `include` |
|---|---|---|---|---|---|
| `tlskit` | A native, sans-I/O TLS and DTLS library: record layer and handshake engines with no I/O in the core, no third-party dependency. | tls, dtls, no-std, sans-io, cryptography | cryptography, network-programming, no-std | `README.md` (the repository README) | `/src/**/*`, `/docs/usage.md`, `/README.md`, `/LICENSE` |
| `tlskit-io` | Operating-system entropy, a monotonic clock and blocking TCP/UDP drivers for the sans-I/O tlskit engines. | tls, dtls, tcp, udp, entropy | cryptography, network-programming | `tlskit-io/README.md` | `/src/**/*`, `/README.md`, `/LICENSE` |
| `tlskit-pki` | The tlskit adapter over pemkit and x509kit: private keys, certificate keys, SHA-256 pins and a display-only certificate summary. Not a validator. | tls, x509, pem, certificate, pinning | cryptography, parser-implementations | `tlskit-pki/README.md` | as `tlskit-io` |
| `tlskit-cli` | The tlskit command line: connect, listen, dtls, probe, inspect, cert. std only, no argument-parsing crate. | tls, dtls, cli, handshake, diagnostics | command-line-utilities, network-programming, cryptography | `tlskit-cli/README.md` | as `tlskit-io` |

All four: `license = "Apache-2.0"` (workspace), `repository = "https://github.com/b1tninja-labs/tlskit"` (a new
`[workspace.package]` key, inherited with `repository.workspace = true`), `rust-version = 1.85`, edition 2024. Each member
has a copy of `LICENSE` (a package ships only its own directory; a symbolic link would not survive Windows) and a README
that is also compiled as a doctest (`#[cfg(doctest)] #[doc = include_str!("../README.md")]` in the crate root, as the core
does with `docs/usage.md`). The valid category slugs and keyword limits were **not checked against crates.io** (offline
tool use only): `cargo package` accepts them, crates.io validates at publish time. Unverified.

`include` patterns are anchored with a leading `/`. Found the first time: the unanchored `"README.md"` also matched
`docs/compliance/README.md` (gitignore semantics), which then shipped.

## What ships (`cargo package --list --allow-dirty -p <package>`)

Totals are the sum of the listed files' sizes on disk, without the two files cargo generates
(`.cargo_vcs_info.json`, `Cargo.toml.orig`) and with `Cargo.lock` counted only where it exists in the package directory
(the workspace lock is at the root, so it counts for the core only). Cargo adds `Cargo.toml`, the normalised manifest,
`Cargo.toml.orig`, `.cargo_vcs_info.json` and the workspace `Cargo.lock` itself; the lock lists only first-party packages.

| Package | Files listed | Bytes on disk | Packaged by cargo |
|---|---|---|---|
| `tlskit` | 68 (66 counted) | 1,641,263 | 68 files, 1.6 MiB, **396.1 KiB compressed** (`cargo package --allow-dirty -p tlskit`, which also built the unpacked crate: ok) |
| `tlskit-io` | 14 (12) | 58,842 | cannot be packaged yet (path dependencies, below) |
| `tlskit-pki` | 11 (9) | 43,733 | cannot be packaged yet |
| `tlskit-cli` | 23 (21) | 217,183 | cannot be packaged yet |

The lists, verbatim:

* `tlskit`: `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml`, `Cargo.toml.orig`, `LICENSE`, `README.md`, `docs/usage.md`, `src/aead.rs`, `src/aes.rs`, `src/auth.rs`, `src/bignum.rs`, `src/cbc.rs`, `src/chacha.rs`, `src/ct.rs`, `src/dtls.rs`, `src/dtls13.rs`, `src/dtls13_keys.rs`, `src/dtls_cookie.rs`, `src/dtls_frag.rs`, `src/dtls_server.rs`, `src/dtls_timer.rs`, `src/ecdsa.rs`, `src/error.rs`, `src/exporter.rs`, `src/ffdhe.rs`, `src/gcm.rs`, `src/hash.rs`, `src/hkdf.rs`, `src/hmac.rs`, `src/lib.rs`, `src/md5.rs`, `src/mont.rs`, `src/p256.rs`, `src/p384.rs`, `src/p521.rs`, `src/prf.rs`, `src/record.rs`, `src/record_dtls.rs`, `src/record_tls10.rs`, `src/record_tls12.rs`, `src/record_tls13.rs`, `src/resume.rs`, `src/rsa.rs`, `src/sha1.rs`, `src/sha2.rs`, `src/signer.rs`, `src/sigverify.rs`, `src/tls.rs`, `src/tls10.rs`, `src/tls10_msg.rs`, `src/tls10_server.rs`, `src/tls12.rs`, `src/tls12_cbc.rs`, `src/tls12_events.rs`, `src/tls12_msg.rs`, `src/tls12_resume.rs`, `src/tls12_server.rs`, `src/tls12_server_resume.rs`, `src/tls13.rs`, `src/tls13_client.rs`, `src/tls13_keys.rs`, `src/tls13_msg.rs`, `src/tls13_resume.rs`, `src/tls13_server.rs`, `src/tls13_server_resume.rs`, `src/weier.rs`, `src/wire.rs`, `src/x25519.rs`
* `tlskit-io`: `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml`, `Cargo.toml.orig`, `LICENSE`, `README.md`, `src/clock.rs`, `src/engine.rs`, `src/lib.rs`, `src/os.rs`, `src/random.rs`, `src/store.rs`, `src/tcp.rs`, `src/udp.rs`
* `tlskit-pki`: `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml`, `Cargo.toml.orig`, `LICENSE`, `README.md`, `src/error.rs`, `src/key.rs`, `src/lib.rs`, `src/spki.rs`, `src/summary.rs`
* `tlskit-cli`: `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml`, `Cargo.toml.orig`, `LICENSE`, `README.md`, `src/args.rs`, `src/certs.rs`, `src/common.rs`, `src/connect.rs`, `src/dtls_cmd.rs`, `src/hello.rs`, `src/inspect.rs`, `src/json.rs`, `src/keylog.rs`, `src/lib.rs`, `src/listen.rs`, `src/main.rs`, `src/names.rs`, `src/out.rs`, `src/probe.rs`, `src/session.rs`, `src/trust.rs`

Nothing from `tests/` ships: no Wycheproof data (`tests/data/wycheproof*`), no OpenSSL or Schannel capture, no test key
or certificate (`tlskit-cli/tests/data`, `tlskit-pki/tests/data`), no `docs/notes`, `ROADMAP.md`, `PLAN.md`, `.github`,
`target` or `clippy.toml`. (Before this change the core's list had 317 entries, `tests/` and `docs/notes` among them.)
The one deliberate non-`src` file of the core is `docs/usage.md` (35 KB, the usage guide): `src/lib.rs` includes it with
`include_str!` under `cfg(doctest)`, so `cargo test --doc` on an unpacked crate would otherwise fail on a missing file;
the normal build and docs.rs do not read it. Cargo prints "ignoring test `wycheproof`" style warnings for the test
targets the include list drops; they are warnings. No root-level `SECURITY.md` ships (it is read from the repository by
GitHub); the README carries the security section.

`cargo publish --dry-run -p tlskit` and `-p tlskit-io`: `error: tlskit cannot be published. package.publish must be set
to true or a non-empty list`. So the dry run is blocked by `publish = false`, as intended, and `publish = false` was
**not** removed, not even temporarily. `cargo package -p tlskit-io|tlskit-pki|tlskit-cli`: `all dependencies must have a
version requirement specified when packaging` (the dependency named is the first path dependency).

## Path dependencies that become version dependencies

Cargo removes `path` when it packages and uses `version` against crates.io, so the conversion is to **add a `version`
next to the `path`** (the path keeps local builds and CI working):

| Manifest | Dependency now | Becomes |
|---|---|---|
| `tlskit-io/Cargo.toml` | `tlskit = { path = ".." }` | `tlskit = { path = "..", version = "0.1.0" }` |
| `tlskit-pki/Cargo.toml` | `tlskit = { path = ".." }` | the same |
| `tlskit-pki/Cargo.toml` | `pemkit = { path = "../../pemkit" }` | `pemkit = { path = "../../pemkit", version = "0.1.0" }` |
| `tlskit-pki/Cargo.toml` | `x509kit = { path = "../../x509kit" }` | `x509kit = { path = "../../x509kit", version = "0.1.0" }` |
| `tlskit-cli/Cargo.toml` | `tlskit`, `tlskit-io`, `tlskit-pki` by `path` | each with `version = "0.1.0"` |

The core's one dependency, `cryptokit`, already carries its `version`. Two guards must be changed in the same commit: `tests/smoke.rs`
(`workspace_members_depend_only_on_members_by_path` refuses a `version` key, and the sibling rule refuses anything but
a path) and the statement in `AGENTS.md` invariant 1 / `docs/notes/workspace.md`. `pemkit` and `x509kit` in turn name
`berkit` by path (`../berkit/crates/berkit`) and must gain a version there before they can be packaged; berkit is not named
by any tlskit member. Also to decide before a release: `publish.workspace` (`false`) on every member, and the
`cargo +1.85` build against the registry versions.

## Publish order across the five repositories

Proposed (no change made; nothing here is verified against crates.io):

1. `cryptokit` (no dependency; 0.1.0 is on crates.io and the core takes it from there), and `berkit` (package `berkit`; `berkit-cli` is
   `publish = false`, a tool of that repository).
2. `pemkit` and `x509kit` (each depends on berkit only; either order).
3. `tlskit` (the core: after `cryptokit`).
4. `tlskit-io` (needs `tlskit`).
5. `tlskit-pki` (needs `tlskit`, `pemkit`, `x509kit`).
6. `tlskit-cli` (needs `tlskit`, `tlskit-io`, `tlskit-pki`).
7. The extras, each a detached package with its own `[workspace]`, **not** published by tlskit's `release.yml`:
   `pemkit-crypt` (needs `pemkit`, `tlskit`, `berkit`), `certpath` (`berkit`, `x509kit`; a plain package of its repository),
   `certpath-tlskit` (needs `certpath`, `tlskit`, `x509kit`), `certpath-fetch` (optional `tlskit` and `tlskit-io`
   for its `https` feature, dev-dependency on `certpath-tlskit`). All four are `publish = false` today and name their
   siblings by path.

`.github/workflows/release.yml` publishes the four tlskit packages in the order 3, 4, 5, 6 and so assumes steps 1 and
2 are already on crates.io.

### The cycle hazard

`pemkit/extras/pemkit-crypt` depends on `tlskit`, and `tlskit-pki` depends on `pemkit`. As **repositories** that is a loop
(pemkit's repository contains something that needs tlskit, tlskit's workspace needs pemkit); as **packages** it is not:
`pemkit` (the core) depends only on `berkit`; `pemkit-crypt` depends on `pemkit` and `tlskit`; `tlskit` depends on nothing;
`tlskit-pki` depends on `pemkit`, not on `pemkit-crypt`. The edges are acyclic, so crates.io accepts each in the order
above. It resolves because the extras are detached packages (`[workspace]` in their own manifests, built from their own
directories) and are published separately, after both of their dependencies. It would become a real cycle only if
`pemkit` itself (even behind a feature, even as a versioned dev-dependency) named `pemkit-crypt` or `tlskit`, or if
`tlskit` named a `pemkit` package; both are forbidden today (`manifest_declares_no_dependencies`, pemkit's own rules).
The one change that stays on the right side is the one this request asked about: `tlskit-pki` could read **encrypted
private keys** by depending on `pemkit-crypt` (package edge `tlskit-pki -> pemkit-crypt -> {pemkit, tlskit}`, no
cycle). It was **not** done: it adds a new first-party dependency edge and a second repository layout rule (pemkit-crypt's
`../../../tlskit` path must resolve beside the pemkit checkout), which is the owner's call and a change to
`tests/smoke.rs`. The command line therefore still refuses an encrypted key (`tlskit-pki::Error::EncryptedKey`, a usage
error that does not echo the file), and the limit is documented in `docs/cli.md`.

## Unverified

* That the crate names, categories and keywords are accepted by crates.io (no network call was made); D1 is the owner's.
* That `cargo publish` of a later member waits for the earlier one to appear in the index (see `docs/publishing.md`).
* The compressed sizes of the three members, which cannot be packaged until the versions are added.

## The `pki` feature (2026-12-13)

**Release order.** `tlskit` names `x509kit = { version = "0.1.0", path = "../x509kit", optional = true }`. The `spki`
module uses `x509kit::PqAlgorithm` and `SubjectPublicKeyInfo::pq_public_key` (ML-DSA keys), which are **not** in the
`x509kit` 0.1.0 on crates.io (published from commit 228ac9a; they arrived in 4647100, 2026-12-06, and the sibling still
says 0.1.0). So, before `tlskit` or `tlskit-pki` 0.2.0 is published:

1. `x509kit` is released with a new version number (its repository).
2. The requirement is raised to it in `Cargo.toml`, `tlskit-pki/Cargo.toml` and `X509KIT` in `tests/smoke.rs`.

`release.yml` guards this: it packages the core with `--features pki`, which compiles against the registry's `x509kit`
and fails while that is too old. A default `cargo publish` would not notice, because the feature is off.

**Git dependents.** A consumer with `tlskit = { git = "..." }` builds with the feature off. With `features = ["pki"]` it
does not: `x509kit` is a `path` outside the repository, which cargo looks for inside the git source and does not find
(`no matching package named x509kit found`). Until the crates are published, such a consumer can patch both siblings:

    [patch."https://github.com/b1tninja-labs/tlskit"]
    x509kit = { git = "https://github.com/b1tninja-labs/x509kit" }

    [patch."https://github.com/b1tninja-labs/x509kit"]
    berkit = { git = "https://github.com/b1tninja-labs/berkit" }

A published crate has no `path` and takes `x509kit` from the registry.
