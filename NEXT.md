# hyperhurd — the next steps

Recorded 2026-12-21, when `D:\code\hvworker` (working tree at `1afb0de`) was copied here and
re-founded as `hyperhurd`. Nothing below is done; the list is the order the work should go in.

## 1. Finish the rename (hvworker → hyperhurd)

The crate names, the `hvworker` binary, the `Cargo.toml` metadata and the `hvworker-*` paths in
`docs/` and `ROADMAP.md` still say hvworker. Decide first: rename everything (crates, binary,
docs) or keep `hvworker-*` crate names and rename only the repository-facing ones (README, ROADMAP
header, `AGENTS.md`). The rename is mechanical but touches every crate; do it as one commit with
`cargo test --workspace` before and after.

## 2. Bring the kits in as workspace crates (the monorepo step)

The `*kit` family under `D:\code` are read-only, sans-I/O Rust libraries. The candidates that match
the Hurd boot chain, in the order the chain needs them:

1. `bootkit` — boot artifacts already held as bytes (MBR, VBR, El Torito, GRUB, BLS, SBAT): the
   `--ide-disk` / MBR path of `hvworker-boot`.
2. `elfobjkit` — read-only ELF reader (program headers, symbols, notes): gnumach's ELF; replaces
   the in-house `elf.rs` reading.
3. `diskkit` — byte-source trait, partition tables (MBR/GPT/Apple): disk plumbing for the IDE and
   virtio-blk models.
4. `fatkit`, `isokit`, `vhdkit`, `imgkit` — volume readers for the images under `D:\hurd`.
5. `vmlinuxkit` — kernel-image identification from bytes.
6. `machinekit` — VM machine state, for the control-plane direction.

Each is a path dependency plus a `[workspace.dependencies]` entry; one `cargo test --workspace`
gates each addition. Do not pull all of them in at once — the first three are the ones the current
Hurd chain actually touches.

## 3. The Hurd boot chain itself

hvworker at the fork point already boots the Debian ports build of GNU Mach to its banner
(`docs/hurd-r6-gnumach-boot-2026-12-20.md`). What is open there, and becomes hyperhurd's own work:

- gnumach stops before the first boot module is loaded (upstream HEAD `1afb0de`).
- The Multiboot facts are a second-hand reading; the `multiboot` collection of the
  `primarysource` MCP server is not served on this host.
- No root device, no `login:`, no Hurd userland.
- The IDE interrupt (IRQ 14) and the ATA path need a real disk image to be exercised against.

## 4. Repository hygiene

- No remote yet. When a GitHub account exists for the persona, `git remote add origin` and push.
- `gh auth login` in WSL `goldstien` is still pending (device code `9309-C718`, started 2026-12-21;
  the SSH key `id_ed25519_egoldstien` exists but is not yet registered on GitHub).
- The `hvworker-viewer` crate is excluded from the workspace; keep it that way or give it a home.
- `docs/` carries ~80 notes; the `organization-review.md` ranked-finding list is the best map of
  what to clean up first (duplicated test drivers, oversized files, the `hvworker-vm` split).