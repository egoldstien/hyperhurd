# CI evidence

The workflow is `.github/workflows/ci.yml`: a `check` job (fmt, clippy, test, doc, build on stable), an `msrv` job (the 1.85
toolchain, `cargo build` and `cargo test`) and a `no_std` job over two targets (`thumbv7em-none-eabi` and
`thumbv6m-none-eabi`, `cargo build --lib --target <target>`), each with `b1tninja-labs/berkit` checked out beside the
repository (`dependencies.md`).

## The run recorded for the roadmap row

Checked on 2026-12-05 with `gh run list` and `gh run view` in the repository:

| Field | Value |
|---|---|
| Run | <https://github.com/b1tninja-labs/x509kit/actions/runs/47496721789> |
| Event and branch | push to `main`, started 2026-12-05T07:58:48Z |
| Commit | `11ed1de67394c5b883c3ec2d6a251941b030a475` (the head of `main` and of `origin/main` when it was checked) |
| Conclusion | success |
| Jobs | `check` success; `msrv` success; `no_std (thumbv7em-none-eabi)` success; `no_std (thumbv6m-none-eabi)` success |

The five earlier runs of `main` listed by `gh run list --limit 8` (back to the scaffold commit) were also successful. What the
record does not show: the `berkit` checkout is the head of its default branch at the time of the run, not a pinned commit, so
a later change in `berkit` can make a rerun differ; the annotations on the run are the Node.js 20 deprecation notice for
`actions/checkout@v4` and nothing about the build. The test `oracles_more::msrv_and_no_std_runs_in_ci` checks that the
workflow still has the jobs and targets named here and that this note carries the URL and the commit; it cannot ask GitHub,
so a new run is recorded by editing this table, not by the test.
