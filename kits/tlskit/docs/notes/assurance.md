# Scheduled assurance workflows

Four workflows under `.github/workflows/assurance-*.yml` look for weaknesses the per-change gates in `ci.yml` do not.
They run on a `schedule` and on `workflow_dispatch` only, never on `push` or `pull_request`: each is slow, noisy or
both, and none of them should block a change. Three are report-only by design; the fourth (Miri) and the correctness
half of the release workflow fail when they find something. Every one fails on a tool or build error, so a green run
means the tool ran.

No Cargo dependency is added. The tools below are installed in the CI job with `cargo install --locked` at a pinned
version (or as a rustup component); they never appear in `Cargo.toml`, `smoke.rs` is unaffected, and `[dependencies]`
and `[dev-dependencies]` stay empty.

## Owner approval

Installing a third-party tool in CI is a decision the owner takes per tool. Nothing here is approved yet.

| Tool | Where | Pinned version | Approved |
|---|---|---|---|
| `cargo-mutants` | `assurance-mutation.yml` | 27.1.0 (latest stable on crates.io on 2026-12-04) | open |
| `cargo-llvm-cov` | `assurance-coverage.yml` | 0.9.3 (latest stable on crates.io on 2026-12-04, published the day before; the owner may prefer to wait for an older release) | open |
| `llvm-tools-preview` | `assurance-coverage.yml` | rustup component of the stable toolchain | open |
| Miri and the nightly toolchain | `assurance-miri.yml` | `nightly` channel, not pinned to a date | open |

The GitHub actions used (`actions/checkout@v4`, `dtolnay/rust-toolchain`) are the ones
`ci.yml` already uses. Every scheduled workflow (these four and `wycheproof-drift.yml`) has `permissions: contents: read`, uses no
secret, uploads nothing (no `upload-artifact`) and sends nothing anywhere: results stay in the job log and the job
summary. The drift job only reads the public Wycheproof repository with `git clone`. The workflows are pinned by tag as `ci.yml` is, not by commit SHA; pinning by SHA
is a decision for `ci.yml` and these files together. The nightly channel moves, so a Miri failure after a nightly bump
may be the toolchain, not the crate: rerun with an earlier nightly before concluding anything.

`nightly.yml` is the one scheduled workflow that needs no tool beyond the stable toolchain: every night it runs the full key-usage-limit walks of `tests/audit_record.rs` (`TLSKIT_AUDIT_SLOW`) and the soak test of `tests/audit_tls13.rs` (`TLSKIT_SOAK`) from sequence number zero, in release mode. The default `cargo test` runs the same assertions from a sequence number a few records short of the limit, through the hidden `fast_forward_sequence` hooks of the record senders.

## What each workflow does

### `assurance-mutation.yml` (weekly, Sunday)

`cargo mutants --file src/<module>.rs --timeout 300 --no-shuffle -j 2`, one matrix job per module: `cbc` (the TLS 1.2
padding) and `hkdf` (the TLS labels). The primitives moved to `cryptokit` on 2026-12-12, which has no mutation
workflow yet. Each mutant is a small change to the
code (an operator flipped, a body replaced); the whole test suite runs against it, and a mutant that the suite does not
fail is a "survivor". Survivors are listed in the job summary (nothing is uploaded).

- Exit status 0, 2 (missed mutants) and 3 (timeouts) do not fail the job. Status 1 (usage), 4 (the unmutated baseline
  failed) and anything else do.
- A survivor means either a test gap or an equivalent mutant (the change does not alter behaviour, for example a
  dead-code branch or a performance-only comparison). It is not a bug in itself. `audit-aead.md`, `audit-ec.md`,
  `audit-hash.md` and `audit-rsa.md` record the earlier hand-made mutation audits; a survivor those audits already
  explain is expected, one they do not is a prompt to add a test or write down why the mutant is equivalent.
- The module list is the primitives only. Handshake and record modules are not mutated: the suite is too slow per mutant
  and most of its mutants would be equivalent or time out.
- The job runs the full `cargo test` per mutant, so a module with many mutants takes hours; the job limit is 350
  minutes. A timed-out job leaves partial results only in the log. Narrow the cargo-mutants run (`--re`, `--file`)
  rather than raising the limit.

### `assurance-coverage.yml` (weekly, Monday)

`cargo llvm-cov` over the whole test suite (debug build, ignored tests not run). It writes a table of line coverage per `src/` file, lowest first, with the
total, to the job summary. There is no threshold. Use it to find files the tests barely reach, then ask whether a
survivor list or a `ROADMAP.md` row already covers them.

### `assurance-miri.yml` (weekly, Wednesday)

`cargo +nightly miri test --lib` and the integration tests `ct`, `wire`, `error`, `hkdf`, `hmac`, `hash`, `prf`, `aes`,
`aead`, `gcm`, `chacha`, with `MIRIFLAGS=-Zmiri-strict-provenance`.

Why this subset: Miri interprets the program about two orders of magnitude slower than native code. The chosen tests
are the small-primitive and codec tests, which run in seconds natively, read no file at run time (Miri's isolation
forbids it; `gcm` embeds its vector file with `include_str!`, which is fine) and use no clock. Skipped on purpose:
`pk_speed`, `hash_speed`, `aes_speed` and `timing` (they measure speed, and Miri measures nothing), the `ec_*`, `rsa`,
`bignum`, `audit_ec`, `audit_rsa` and `sigverify` tests (big-number loops that would run for hours), the handshake,
record, DTLS, resume, robustness and noleak tests (large, and they drive the big-number code), and the tests that read
files (`wycheproof`, `docs_sync`, `roadmap_rows`, `smoke`, `robustness*`).

The crate has `unsafe_code = "forbid"`, so Miri is not expected to find a memory error in the crate. What it does check
is that the tests and the code obey the language's rules under an interpreter (no out-of-range index that happens to be
benign, no use of uninitialised memory in the standard library paths used, no pointer-to-integer tricks, which
strict provenance forbids). A failure here is a failure of the job: it means a diagnostic or a failing test under Miri.

### `assurance-release.yml` (weekly, Friday)

Job `release-tests`: `cargo test --release`, then the same with `RUSTFLAGS="-C overflow-checks=on"`. The first runs the
tests that are skipped or too slow in debug (including the X25519 million-iteration vector that `ci.yml` also runs) and
checks the optimised build behaves like the debug one; the second keeps arithmetic overflow detection in an optimised
build. Both fail the job when a test fails. Cost: on the development machine the plain release run took roughly
ten minutes and the overflow-checked run over an hour (the million-iteration X25519 vector is the slow part), so the
job limit is 240 minutes; if it is still hit, split the second run into its own job or skip that one vector there.

Job `timing`: builds `tests/timing.rs` (a compile error fails the job), runs its three ignored tests with
`--ignored --nocapture --test-threads=1`, and writes the ratio lines to the
job summary. The step never fails the job on a test result: the tests assert only very loose bounds (0.5 to 2.0), and
a CI runner is a shared virtual machine whose clock and neighbours change from run to run.

## What a failure means

- Mutation: a failed job is a tool or baseline problem (the unmutated tree failed its tests, or `cargo install`
  failed). Survivors are in the summary and never fail the job.
- Coverage: a failed job means a test failed under instrumentation, or the tool failed.
- Miri: a Miri diagnostic or a test that fails under Miri. Reproduce locally with the commands below before changing
  code; check first that the nightly did not move.
- Release: a test failing only in release or only with overflow checks on is a real finding (optimisation-dependent
  behaviour, or arithmetic that wraps), whichever of the two runs fails.
- Timing: nothing fails the job. Look at the ratios; a ratio far from 1.0 that repeats on a quiet machine is worth an
  investigation.

## Run each one locally

PowerShell, from the crate directory. Tools install once.

    # mutation (installs cargo-mutants; one module, takes a long time)
    cargo install --locked cargo-mutants --version 27.1.0
    cargo mutants --file src/ct.rs --timeout 300 --no-shuffle -j 2
    Get-Content mutants.out\missed.txt

    # coverage
    rustup component add llvm-tools-preview
    cargo install --locked cargo-llvm-cov --version 0.9.3
    cargo llvm-cov --no-report
    cargo llvm-cov report
    cargo llvm-cov report --lcov --output-path $env:TEMP\lcov.info

    # miri (needs the nightly toolchain with the miri component)
    rustup toolchain install nightly --component miri
    $env:MIRIFLAGS = "-Zmiri-strict-provenance"
    cargo +nightly miri setup
    cargo +nightly miri test --lib
    cargo +nightly miri test --test ct --test wire --test error --test hkdf --test hmac --test hash --test prf --test aes --test aead --test gcm --test chacha
    Remove-Item Env:MIRIFLAGS

    # release and overflow checks
    cargo test --release
    $env:RUSTFLAGS = "-C overflow-checks=on"
    cargo test --release
    Remove-Item Env:RUSTFLAGS

    # timing smoke tests (quiet machine, nothing else running)
    cargo test --release --test timing -- --ignored --nocapture --test-threads=1

`mutants.out`, `lcov.info` and `timing.txt` are scratch output: `mutants.out` is covered by `.gitignore` (`*.out`); write
the others outside the repository (`target` is also ignored, so `--output-path target\lcov.info` is safe). Set
`CARGO_TARGET_DIR` to a directory outside the tree to keep the instrumented and Miri builds apart from `target`.

## Honest limits

- None of these is a proof. Mutation testing measures whether the tests notice small code changes, not whether the code
  is correct, and equivalent mutants make a zero-survivor count unreachable. Line coverage says a line ran, not that a
  test would fail if it changed; the `ROADMAP.md` rule (a test that cannot fail is not a test) still applies.
- Constant time cannot be shown by timing on shared runners. The timing test sees a gross leak (the positive control,
  an early-exit comparison, is about a thousand times slower on a late mismatch) and nothing smaller than the noise,
  which on a CI virtual machine is far larger than the few cycles a real leak costs. It also measures one compiler,
  one optimisation level and one CPU. The evidence for the constant-time claims (`ROADMAP.md` D6, `secret-flow.md`) is
  the construction of the code (no secret-dependent branch or index), not this test.
- Miri does not model timing, caches or secret-dependent control flow at all, and with `unsafe` forbidden it has little
  to find; it is a cheap extra check of the interpreter-visible rules.
- The Miri subset leaves out the code that handles big numbers and curves, the parts with the most arithmetic, because
  they are too slow to interpret. Release builds with overflow checks cover that arithmetic natively.
- All results are for `x86_64` Linux on a GitHub-hosted runner. Nothing here exercises another target, and no
  third-party peer exists in the dev set (`AGENTS.md` invariant 10).
- Not verified when this was written: none of the four workflows has run on GitHub, and `cargo-mutants`,
  `cargo-llvm-cov` and Miri were not installed on the machine used to write them, so their command lines and the
  parsing of their output files (`mutants.out/missed.txt`, the llvm-cov JSON layout) are from the tools' documented
  behaviour and have not been exercised here. The first scheduled or manual run is the test; expect to correct the
  summary steps. The release commands and the timing test were run locally.
