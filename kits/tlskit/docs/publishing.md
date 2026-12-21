# Publishing to crates.io

Nothing here has been run. No crate is published, `publish = false` is set in `[workspace.package]` (so for the four
packages `tlskit`, `tlskit-io`, `tlskit-pki` and `tlskit-cli`), and ROADMAP D1 (the name) is the owner's decision. This
page prepares the setup so that a release is a tag push. What each package contains, the path-to-version changes and the
order across the repositories are in `docs/notes/packaging.md`.

The Trusted Publishing facts below come from the crates.io page <https://crates.io/docs/trusted-publishing> as read by
the `rdpkit` session on 2026-12-05 (RFC 3691 is the design); this repository's session did **not** re-read it. Read it
again before relying on a detail, since crates.io changes.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## Prerequisites (from the crates.io page)

- A crate must **already be published** before a trusted publisher can be added: the first publish of each crate needs
  an API token, made by the owner, used once from a terminal with `cargo login`, never stored in a repository or given to
  an agent. Trusted Publishing is for every later release.
- You must be an owner of the crate on crates.io.
- The repository must be on GitHub.

## One-time setup, in order (the owner's steps)

1. Decide the names (D1). A public lookup answers 404 for a free name (`https://crates.io/api/v1/crates/<name>`); this
   session made no such lookup and claims nothing about the four names `tlskit`, `tlskit-io`, `tlskit-pki`, `tlskit-cli`.
2. Publish the repositories this one depends on first (`berkit`, `pemkit`, `x509kit`; `cryptokit` 0.1.0 is already on crates.io; `docs/notes/packaging.md`), then
   make the four manifests publishable: add `version = "0.1.0"` next to each `path` dependency (the table in
   `packaging.md`), change the guards in `tests/smoke.rs` that forbid it, and remove `publish = false` from
   `[workspace.package]` **only when you say to publish**. The other fields (`description`, `license`, `repository`,
   `readme`, at most five `keywords`, `categories`, `rust-version`, `include`) are set.
3. `cargo package --list -p <each>` and `cargo publish --dry-run -p <each>` from the repository root. Only `tlskit` can be
   dry-run before its dependants exist on crates.io; `tlskit-io` needs `tlskit` there first.
4. Publish `0.1.0` once per crate with an API token, in dependency order: `cargo publish -p tlskit`, then `-p tlskit-io`,
   then `-p tlskit-pki`, then `-p tlskit-cli`.
5. On crates.io, for **each of the four crates**: Settings, Trusted Publishing, Add, GitHub: repository owner
   `b1tninja-labs`, repository name `tlskit`, workflow filename `release.yml`, environment `release`.
6. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a deployment branch or tag
   rule. This is the human gate before any release.
7. Revoke the first API token on crates.io (Account Settings, API Tokens) once Trusted Publishing works.

`.github/workflows/assurance-release.yml` is a different workflow (scheduled release-mode tests, unrelated to publishing)
and is untouched: crates.io binds a trusted publisher to the workflow **file name**, which is why the publishing workflow
is a separate `release.yml`.

## A release

Bump `version` in the root `Cargo.toml` and in the three members (the verify job fails when they differ), commit, tag
`v<version>` and push the tag. `.github/workflows/release.yml`:

1. `verify`: checks the tag against the version of all four packages, runs `cargo fmt --all --check`, `clippy --workspace
   --all-targets -D warnings`, `cargo test --workspace`, `cargo doc --workspace --no-deps` with `-D warnings`, and
   `cargo package --list` for each package. Like every workflow it checks out `tlskit` and the siblings `berkit`,
   `pemkit`, `x509kit` beside each other (public repositories, no token; `tests/smoke.rs` reads the file).
2. `publish` (`needs: verify`, `environment: release`, `permissions: id-token: write`): waits for the environment
   approval, takes a short-lived token from `rust-lang/crates-io-auth-action`, then runs `cargo publish -p tlskit`,
   `-p tlskit-io`, `-p tlskit-pki`, `-p tlskit-cli`, in that order.

A published version cannot be deleted from crates.io, only yanked, so the dry run and the approval are the safety.
Today the last step cannot succeed: `publish = false` makes `cargo publish` refuse, and the path dependencies have no
version; that is the intended safety until the owner decides. The workflow was **not run**.

### Waiting for the index between members

`tlskit-io` needs `tlskit` to be visible in the registry index when it is published. What was checked here: the pinned
toolchain is `stable` (`rust-toolchain.toml`, `dtolnay/rust-toolchain` at the `stable` branch), `cargo 1.100.0` is what
this machine has, its `cargo publish --help` lists `--dry-run`, `--package` and `--workspace` and **no wait option**. What
was **not** verified: that `cargo publish` itself waits until the uploaded crate appears in the index before it returns
(recalled from cargo's behaviour of the last several years, not read from a document in this session). The workflow
therefore adds no `sleep`; if the first real release shows `tlskit-io` failing with "no matching package named `tlskit`",
add a retry or a pause between the publish steps, or use `cargo publish --workspace`, which publishes the members in
dependency order and which the help text of this cargo lists (its waiting behaviour is likewise not verified).

## Pinned actions

The workflow pins each action to a commit, copied from the template of the `rdpkit` session (looked up there through
the GitHub API on 2026-12-05; not re-looked-up here): `actions/checkout` v6 `d23441a48e51...`, `rust-lang/crates-io-auth-action`
v1.0.6 `3268eb413133...` and `dtolnay/rust-toolchain` (stable branch) `39008827e6b4...`. Update a pin deliberately and
re-read the action's change log. `ci.yml` and the `assurance-*` workflows still use floating tags; pin them the same
way when they are next edited.

## The family

Every sibling repository needs its own `release.yml` and its own trusted-publisher entries, and the order is the one in
`docs/notes/packaging.md`: `berkit`, then `pemkit` and `x509kit`, then this repository's four packages, then the extras
(detached packages that this workflow does not publish).

## Exact commands (prepared 2026-12-05, not run)

State: every member dependency carries `version = "0.1.0"` beside its `path` (`tests/smoke.rs` accepts exactly a plain `X.Y.Z`
beside a `path`, nothing else); `publish = false` (workspace) is still set and is removed in separate commits, per crate,
only when that crate's turn comes.

Today `cargo package -p tlskit` passes (it has no dependencies); `tlskit-io`, `tlskit-pki` and `tlskit-cli` fail only because
`tlskit` (and, for `tlskit-pki`, `pemkit` and `x509kit`) are not on crates.io yet.

1. `tlskit`: remove `publish = false` for the core (the member must stop inheriting `publish.workspace`), commit, push, then
   `cargo package -p tlskit` and `cargo publish -p tlskit`.
2. `tlskit-io`: after `tlskit` is indexed: `cargo package -p tlskit-io`, `cargo publish -p tlskit-io`.
3. `tlskit-pki`: after `tlskit`, `pemkit` and `x509kit` are indexed: `cargo package -p tlskit-pki`, `cargo publish -p tlskit-pki`.
4. `tlskit-cli`: after the three above: `cargo package -p tlskit-cli`, `cargo publish -p tlskit-cli`.
