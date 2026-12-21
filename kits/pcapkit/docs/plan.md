# Portfolio position

This file has the shape `projecthub shells generate` gives generated projects, written by hand because `pcapkit` is
**not yet registered** in `D:\code\PORTFOLIO.md`. When it is registered, regenerate this file from the portfolio plan
and discard this one. Two documents govern this project and they govern different things: the obligation table in
[../ROADMAP.md](../ROADMAP.md) governs the work - which rows exist and what evidence closes one - and this file governs
sequencing: where the project sits, what must exist before it ships behaviour and what must not be started while it is
unfinished. `PORTFOLIO.md` at the workspace root is the authority on both.

## Position

**Tier: not assigned. Wave: not assigned.** Registration has not happened and this commit edits no workspace-root file.
The practical position is that of a support library for `pxekit`: it exists so packets captured on a Hyper-V host
become fixtures (`hv.fixtures`, `hv.arch-observed` in pxekit's `ROADMAP.md`), which makes `pxekit` the first consumer.

## Depends on

- **No other project in the workspace.** `pcapkit` has no dependency on any pxekit crate; the converter that needs both
  libraries lives on pxekit's side (owner decision D8).
- **The primary texts** (`ROADMAP.md` rows `src.*`, owner decision D7). The pcap, pcapng and link-type drafts have been
  read and the rows built from them; IEEE 802.3 and 802.1Q have not, and the link rows rest on IETF and IANA
  restatements (`docs/sources.md`).
- **A packet capture from a Hyper-V host** (`hv.capture.sample`, owner decision D6, the same ask as pxekit's D7). It
  blocks `hv.capture.pktmon` and the checked-in sample, not the format rows.

## Consumed by

- **pxekit** - converts the output of `hv.extract.udp` and `hv.extract.tcp` into its fixture text format. It owns the
  fixture format, the protocol decoding and the lab server.
- **hyperward** - may use the capture how-to (`docs/capturing.md`) in its lab procedure; it needs no code
  from this crate.

## Sequencing rules

- At most two projects in the portfolio carry real effort at once; check `PORTFOLIO.md` before starting M1.
- Do not start M4 before M1 to M3 rows it drives are `[ok]`: an extractor over unbuilt readers is a shell.
- No row is closed on a source marked web-read or unverified in `docs/sources.md`; re-read it raw first (`src.recheck`).
- Do not create reassembly, ETL or live-capture code ahead of its decision: `PLAN.md` lists them as deliberately not built.

Protocol facts come from `docs/sources.md` and the RFC Editor record, never from memory. This file positions the work; it
is not a source for anything a row cites.
