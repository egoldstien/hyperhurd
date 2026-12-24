# hyperhurd — the next steps

Recorded 2026-12-21, when `D:\code\hvworker` (working tree at `1afb0de`) was copied here and
re-founded as `hyperhurd`. Step 2 (the monorepo import) is done; the rest is the order the work
should go in.

## 1. Finish the rename (hvworker → hyperhurd)

The crate names, the `hvworker` binary, the `Cargo.toml` metadata and the `hvworker-*` paths in
`docs/` and `ROADMAP.md` still say hvworker. Decide first: rename everything (crates, binary,
docs) or keep `hvworker-*` crate names and rename only the repository-facing ones (README, ROADMAP
header, `AGENTS.md`). The rename is mechanical but touches every crate; do it as one commit with
`cargo test --workspace` before and after.

## 2. Bring the kits in as workspace crates (the monorepo step) — DONE

All 21 `*kit` repositories under `D:\code` are imported into `kits/` (placeholder root + `crates/*`
for the multi-crate ones; direct crates for the single-crate ones). The workspace root
`Cargo.toml` lists every kit's crates explicitly. `cargo check --workspace` passes with 50
packages. The `symkit` kit was renamed `symsrvkit` (2026-12-22; `symsrvkit`, `symsrvkit-net`, `symsrvkit-mcp`, `symsrvkit-cli`) and its key, PE and PDB code split into the new `pdbkit` kit; both resolve their path dependencies inside the workspace. `symsrvkit` also needed `cabkit` and `certpath` (partial import, see `kits/certpath/IMPORT.md`), and `kits/pekit` was refreshed to 0.2.0. `cargo test -p symsrvkit -p symsrvkit-net -p symsrvkit-mcp -p symsrvkit-cli -p pdbkit -p cabkit -p certpath -p certpath-tlskit -p pekit@0.2.0` passes.

What remains for the Hurd chain specifically: wire the kit crates into `hvworker-boot` (bootkit,
elfobjkit, diskkit) and the image readers (fatkit, isokit, vhdkit, imgkit) as actual path
dependencies of the hvworker crates, replacing the in-house readers one at a time.

## 3. The Hurd boot chain itself

hvworker at the fork point already boots the Debian ports build of GNU Mach to its banner
(`docs/hurd-r6-gnumach-boot-2026-12-20.md`). What is open there, and becomes hyperhurd's own work:

- gnumach stops before the first boot module is loaded (upstream HEAD `1afb0de`).
- The Multiboot facts are a second-hand reading; the `multiboot` collection of the
  `primarysource` MCP server is not served on this host.
- No root device, no `login:`, no Hurd userland.
- The IDE interrupt (IRQ 14) and the ATA path need a real disk image to be exercised against.

## 4. Repository hygiene

- **The environment is the WSL `goldstien` distro.** The repository is developed on Windows (WHP,
  the PowerShell gates under `scripts/`) but its commits are signed by the persona in WSL: user
  `egoldstien`, GPG key `A6ECC48554EED3B2A7EF1DAECC7C484FD2CE0997` (`Eli Goldstein (persona)`),
  SSH key `~/.ssh/id_ed25519_egoldstien`, `gh` installed, and the tree visible at
  `/mnt/d/code/hyperhurd`. `.githooks/pre-commit` states this on every commit; the directory is
  wired up by `core.hooksPath = .githooks` in `.git/config`. Rust **is** installed in that
  distro (rustup, stable 1.101.0, installed 2026-12-24 with `build-essential`; `cargo check
  --workspace` passes there). The gate scripts under `scripts/` are PowerShell, so they still
  run on Windows; the `cargo` gates themselves can run in WSL.
- No remote yet. When a GitHub account exists for the persona, `git remote add origin` and push.
- `gh auth login` in WSL `goldstien` is still pending (device code `9309-C718`, started 2026-12-21;
  the SSH key `id_ed25519_egoldstien` exists but is not yet registered on GitHub).
- The `hvworker-viewer` crate is excluded from the workspace; keep it that way or give it a home.
- `docs/` carries ~80 notes; the `organization-review.md` ranked-finding list is the best map of
  what to clean up first (duplicated test drivers, oversized files, the `hvworker-vm` split).