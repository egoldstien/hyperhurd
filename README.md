# hyperhurd

`hyperhurd` is a user-mode virtual machine monitor for Windows: a Rust workspace that runs real guests on the Windows Hypervisor
Platform (WHP), with no QEMU and no Hyper-V virtual machines. Its headline work is booting **Debian GNU/Hurd i386** — a real
`gnumach` kernel, a serial console, a legacy PC — and Linux is the guest it was built against first.

The project is a research prototype, not a product. Everything below was produced on a Windows development host with the owner's word
in chat before any partition was started; a fact that only a source or a recorded run confirms is marked as such, and the rest is
labelled **unconfirmed** (`docs/sources.md`, `ROADMAP.md`).

## Boot the Hurd

The Hurd is the guest the monitor is being shaped around. The ladder, rung by rung, and where each one stands:

| Rung | What was shown | Status | Record |
|---|---|---|---|
| R1 to R5 | a hand-assembled rehearsal kernel: 23 early-boot steps (Multiboot, CPUID, CMOS, 8042, 8259, PIT, GDT/IDT, paging, ticks, PCI scan) on a real partition | done | `docs/hurd-rehearsal-real-run-2026-12-20.md` |
| R6 | the **real GNU Mach** (Debian ports build): banner and start-up log on COM1, then quiet with the clock still ticking — no root device, so silence is the expected end | done | `docs/hurd-r6-gnumach-boot-2026-12-20.md` |
| R6b | the installer from media: a DHCP lease on the NE2000, name servers, and "Choose a mirror of the Debian archive" — on **one processor**, with `--multiboot-smp-tables` and ACPI tables | done (16.67) | `docs/targets/legacy.md` |
| R7 | a boot from a disk image | planned: option A (a preinstalled image, read-only then RAM writes) is the recommended step | `docs/hurd-mirror-disk-plan-2026-12-23.md` |
| R8 | a `login:` prompt | planned | `docs/hurd-plan.md` |

The run that reached the mirror choice (16.67, 2026-12-23, one partition, owner's word): release build, 1024 MiB, one vCPU,
`--multiboot-kernel` with the two Hurd server modules, `--legacy-irq`, `--multiboot-smp-tables`, `--legacy-nic ne2000`, the
in-process switch — exit 0, 314,024 exits, six Enters. What it cannot yet do is go past the mirror: the switch has no DNS or HTTP
and the IDE disk is read-only, which is the next decision (see the mirror/disk plan above).

### What it takes to reproduce

- A Windows host with the **Windows Hypervisor Platform** feature enabled; `hypervkit info` says whether it is present.
- The three Debian ports files, kept outside every repository and read in place (never copied in): the inflated `gnumach`,
  `ext2fs.static` and `exec.static`. They were fetched once with the owner's word (`D:\temp\hvmkit-hurd-files` in the recorded
  run; anything under `D:\hurd` is another VM's and was never touched).
- **One partition at a time.** Nothing here starts a partition without the owner's word in chat; other people's VMs may be running
  on the same host.

### The command line

The whole boot is one `run` invocation (module strings and `root=` are the run's reading of the Hurd boot convention, marked
**unconfirmed** where they are):

    hyperhurd run --multiboot-kernel <gnumach>
      --multiboot-module "<ext2fs.static>=ext2fs --readonly --multiboot-command-line='${kernel-command-line}' --host-priv-port='${host-port}' --device-master-port='${device-port}' --exec-server-task='${exec-task}' -T typed '${root}' '$(task-create)' '$(task-resume)'"
      --multiboot-module "<exec.static>=exec '$(exec-task=task-create)'"
      --multiboot-cmdline "root=device:hd0s1 console=com0"
      --legacy-irq --multiboot-smp-tables
      --legacy-nic ne2000
      --mem-mib 1024 --cpus 1 --timeout-secs 420 --verbose --follow

`--legacy-irq` brings up the 8254, the 8259 pair, COM1 and the legacy IDE; `--legacy-nic ne2000` the NE2000 card the Hurd's
`netdde` drives; `--multiboot-smp-tables` the ACPI tables the installer's `acpi` server needs — without an RSDP the lookup of
`/servers/acpi` restarts forever and `netdde` never brings the network up; the tables are allowed with one processor, which is
what R6b runs on. A Linux run is byte-identical to before any of this existed: every Multiboot, legacy and Windows behaviour is
opt-in, and a Linux boot never touches them.

### What you will see

The guest's serial text, timestamped with `--follow`: the Mach banner, the memory map, the PCI and device probes, the RTC, the
8259 and the PIT — and then, with the installer, the DHCP lease and the mirror-choice screen. At the end of the run the monitor
prints a report: exits per vCPU, interrupts delivered, the device traffic, and every counter that saturated. The run ends on
power-off or on the timeout; an 8042 reset (`guest reset`) ends the run with exit code 0 and does not restart the guest.

### Where to read next

- `docs/targets/legacy.md` — the Hurd ladder in full, with the dated run-by-run updates (sections 16.60 to 16.67 are the current state).
- `docs/hurd-plan.md` — what the Hurd needs of the monitor, rung by rung, and the questions still open.
- `docs/hurd-mirror-disk-plan-2026-12-23.md` — the mirror and disk decision that stands between the installer and `login:`.
- `docs/targets/linux.md`, `docs/targets/windows.md` — the other two guest targets, written in parallel.
- `docs/quickstart.md` — building, the flags, and the rules for starting partitions.

## Quickstart

    cargo run -- info                        # is WHP present? starts no partition
    scripts\demo-boot.ps1 -IUnderstand       # boots the host's WSL2 kernel once, boot shown live

    cargo build --release -p hypervkit       # the command-line program
    cargo test --workspace                   # the pure-model crates; the partition tests are #[ignore]

`cargo run` alone runs nothing useful; the program is `hypervkit` (`cargo run -p hypervkit -- run ...`). Starting a partition on
the development host is the owner's call in chat, so the guest tests are ignored by default and run one at a time through
`scripts\run-guest-tests.ps1` (`-List` names them, runs nothing).

## What it is

- **WHP bindings, `unsafe` confined** — `hypervkit-whv` (the WHP platform calls) and `hypervkit-winsys` (console modes) are the
  only crates with `unsafe`; the workspace forbids it everywhere else.
- **A monitor** — `hypervkit-monitor` runs a guest: exit handling, MMIO and port decoding, interrupts, the run report.
- **Pure models with unit tests** — the chipset, PCI, virtio, VMBus, boot formats and network models start no partition and are
  tested against golden bytes and deterministic fuzz suites.
- **Guest-side drivers** — `hypervkit-netvsp`, `hypervkit-storvsp`, `hypervkit-vmbus-guest` and friends, tested round-trip against
  the host models.
- **The command line** — `hypervkit` is the program: `run` to boot a guest, `info` to check WHP.

The current crate map is "Sides and crates" in `docs/layout.md`.

## Use

    cargo add hypervkit    # after the first publish; the name is not yet reserved
    cargo run

The flags that exist are listed by `hypervkit --help`. Beyond the basic `run`, the guest-facing ones are `--kernel`,
`--initrd`, `--console`, `--net` / `--net-switch` / `--net-peer`, `--gpu` / `--framebuffer` / `--fb-snapshot`, and for the
legacy and Multiboot guests `--multiboot-kernel`, `--multiboot-module`, `--multiboot-cmdline`, `--legacy-irq`,
`--multiboot-smp-tables`, `--legacy-nic` and `--ide-disk` / `--ide-compat`. Every Windows-shaped behaviour is behind
`--guest-dialect windows` and its own opt-in flags. `docs/quickstart.md` has the full table.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). All four gates must pass before a change is done; `scripts\gate.ps1`
runs them. Contributing: `CONTRIBUTING.md`.

## Scripts

`scripts\gate.ps1` runs the four gates; `scripts\run-guest-tests.ps1` runs the ignored partition tests one at a time, only on
purpose (`-List` names them, runs nothing); `scripts\demo-boot.ps1 -IUnderstand` boots the WSL2 kernel once and shows the boot
live; `scripts\view-snapshot.ps1 in.ppm out.png` converts a framebuffer snapshot (starts nothing); `scripts\sync-upstream.ps1`
reports what is new upstream since the last merge. See `scripts/README.md`.

## History

The dated appendix, kept as history:

- **2026-12-20 (through 0c254d9).** The real `gnumach` reached its banner (`docs/hurd-r6-gnumach-boot-2026-12-20.md`); two
  monitor defects were fixed from it (the entry point of a kernel linked at 0xC1000000, and the tick rate, about 65 to 70 Hz
  becoming about 95 Hz). Before it, a hand-assembled rehearsal kernel passed 23 early-boot steps on a real partition, the IDE
  interrupt (IRQ 14) was delivered through the 8259 pair, and a 1 ms system timer period held for a legacy-irq run. On the
  Windows side, offline: a bounded VSS message codec, the opt-in `--ic-host-shaped` flag (from decompile, unconfirmed), and a
  security review (`docs/security-review-3-2026-12-20.md`: 0 High, 0 Medium, 4 Low, all fixed in 778fcb2). A resolved-configuration
  oracle for 134 command lines and 512 device subsets (`docs/targets/migration-m0-2026-12-20.md`), a sixth mutation audit
  (586 mutants, 81.9 per cent killed, 95.9 after the survivor tests), and the target documents for the three guests.
  **Figures (2026-12-20, `git archive HEAD` of cedd0f3, fresh target directory outside the repository):**
  `cargo test --workspace --no-fail-fast` 2752 passed, 0 failed, 102 ignored over 191 `test result` lines;
  `scripts\run-guest-tests.ps1 -List` printed 91 ignored tests.
- **2026-12-20 (through 38ccf54).** Guest reset: with `--legacy-irq`, a guest write of the 8042 command `0xFE` ends the run as
  `Ending::GuestReset` with exit code 0, and the monitor does not restart the guest. The end-of-run report prints the storvsc
  and `vmbus host:` blocks only when a counter is non-zero. The Windows integration components got their host behaviour from
  decompile, behind `HostPolicy`, off by default. **Figures (2026-12-20, 0c254d9):** `cargo test --workspace --no-fail-fast`
  2622 passed, 0 failed, 94 ignored.
- **2026-12-19.** The measurement that predates the Windows and Hurd work: 1643 passed, 0 failed, 43 ignored
  (`ROADMAP.md` has the per-crate figures at a040c4b).

**Open owner questions** (listed, none answered here): the Hurd questions `Q1` to `Q12` of `docs/hurd-plan.md` (the disk and its
location, Q3, is the one that gates R7), `W11` to `W15`, `B-Q1` to `B-Q11`, finding F2 of `docs/security-review-2026-12-20.md`,
whether two partitions need two processes, the `primarysource` MCP restart for the `multiboot`, `ahci` and `nvme` collections, and
the approval to push.

## The author

This workspace is kept by **Eli Goldstein**, a fictional author — a pen name, a ghostwriter persona — whose commits are signed
`Eli Goldstein <eligoldstien@proton.me>`. He is a backend developer in Tel Aviv: Rust by day, distributed systems because they
keep him honest, and the history of the ancient Mediterranean on the side. He takes his coffee the way he takes his systems:
single-origin, carefully ground, and occasionally over-extracted. Tel Aviv is where he is — a city of start-ups and shawarma
stands that never quite sleeps, which suits a project that boots its own kernels one evening and finds a Hurd banner the next.

The name is a working fiction, not a brand: the persona keeps the real identity out of public commits, and every check-in in this
repository is made under his name. If you ever spot a commit that looks like it was written by someone who has never touched a
partition, that is probably him, too.