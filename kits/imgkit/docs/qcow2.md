# qcow2: sources, ladder, and open questions

Status: research only (2026-12-16). No qcow2 code exists. Everything about the qcow2 format in this file is
**UNVERIFIED** unless a line says it was checked against a source on disk. No qcow2 specification text was found on
this machine, so no field offset, magic, or constant appears below on purpose.

## 1. Sources found on this machine

| Source | Path / location | Status |
|---|---|---|
| qcow2 spec text (`docs/interop/qcow2.rst` / `.txt`) | none found | MISSING |
| QEMU source checkout or docs | none found under `D:\reference`, `D:\github`, `D:\code`, `D:\tools` (name search for `qemu*`/`qcow*`; the only hits were pxekit fixtures and notes, and a false match inside a Drive file id) | MISSING |
| Windows QEMU install | `C:\Program Files\qemu` absent; no `qemu-img.exe` on PATH or in Program Files | MISSING |
| `primarysource` MCP corpora | `man` (Linux man-pages): no section matches "qcow2 qemu-img". `virtio` (1.0/1.1/1.2): no qcow2 content. `info` is GNU manuals only (binutils, coreutils, gcc, gdb, glibc, make). No qemu or qcow2 collection is served | NOT PRESENT |
| `D:\reference` folders | none relevant (`kerneldocs`, `distdocs`, `compfmt` hold no QEMU material) | NOT PRESENT |
| **qemu-img in WSL distro `archlinux`** | `/usr/sbin/qemu-img`, pacman package `qemu-img 11.1.4-1`, reports `qemu-img version 11.1.4` | **PRESENT, usable as test oracle** |
| WSL `docker-desktop` | no qemu-img | absent |
| Related note | `D:\code\pxekit\docs\research\qemu-capture-notes.md` says `qemu-system-x86_64` 11.1.4 is installed in the same WSL environment | consistent with the above |

The Arch package ships no `/usr/share/doc/qemu*` and no qcow2 spec file, so the oracle gives behaviour, not text.

### Where the spec lives (not fetched; fetch before implementing)

Authoritative: QEMU's in-tree document `docs/interop/qcow2.rst` (older releases: `docs/interop/qcow2.txt`) in the
QEMU git repository, https://gitlab.com/qemu-project/qemu (mirror https://github.com/qemu/qemu). The rendered
page is https://www.qemu.org/docs/master/interop/qcow2.html. Related: `docs/interop/qcow2.rst` is also the
reference for the extended L2 (subcluster) and compression-type header extensions; `docs/system/qemu-block-drivers`
documents image options. Pin a QEMU tag matching 11.1.4 when fetching so the spec and the oracle agree. Once
fetched, store it under `D:\reference` (for example `D:\reference\qemu\`) and record the tag and file hash in
`docs/sources.md` (owned by another agent).

## 2. Proposed ladder

Every rung is gated by: read the pinned spec section first, then write tests. Until the spec is on disk every rung
below is **blocked on the spec** in addition to whatever is listed. The oracle for all rungs is WSL
`qemu-img` 11.1.4 (`wsl -d archlinux -- qemu-img ...`), run only against files under `D:\temp` or a scratch dir.
A test that cannot fail is not a test: for each rung, corrupt one field and watch the test fail.

1. **Header v2 and v3 parse (`info`).** Obligation: parse the fixed header, version, cluster size, virtual size,
   L1 location, refcount table location, backing-file name, header extensions, feature bits (incompatible,
   compatible, autoclear); reject unknown incompatible features rather than guess. Oracle: `qemu-img create -f
   qcow2` for v2 (`-o compat=0.10`) and v3 (`compat=1.1`), compare against `qemu-img info --output=json`. Blocked
   on: spec (all field layout UNVERIFIED).
2. **L1/L2 read path (raw extraction).** Obligation: map guest offset to host cluster through L1 and L2, treat
   unallocated as zeros, bounds-check every table offset and cluster index (hostile input). Oracle: write a
   pattern with `qemu-io` or `qemu-img convert` from a known raw file, then compare our read to
   `qemu-img convert -O raw`. Blocked on: spec; rung 1.
3. **Zero clusters and unallocated semantics.** Obligation: distinguish zero-flagged from unallocated (matters
   with a backing file); v3 only (UNVERIFIED that v2 lacks it). Oracle: `qemu-img convert` with sparse input,
   `qemu-img map --output=json`. Blocked on: spec.
4. **Refcount tables and `check`.** Obligation: read refcount table and blocks, variable refcount width (v3
   header field, UNVERIFIED), detect leaks, overlaps and out-of-range refs. Oracle: `qemu-img check` on images we
   and QEMU produced; deliberately corrupted images (flip refcount bytes) must be flagged the same way. Blocked
   on: spec; rungs 1-2.
5. **Backing files.** Obligation: parse backing name and format, resolve relative to the image, read-through for
   unallocated clusters, loop and depth limits, no silent probing of the backing format (QEMU's format-probing
   security history is UNVERIFIED here and should be checked against QEMU docs). Oracle: `qemu-img create -b`,
   `qemu-img convert` flattening. Blocked on: spec; rung 3.
6. **Writer v3, uncompressed, no backing (`create`, `convert` raw to qcow2).** Obligation: allocate clusters,
   maintain L1/L2 and refcounts consistently, deterministic output. Oracle: `qemu-img check` passes and
   `qemu-img convert -O raw` round-trips byte-identical; `qemu-img compare`. Blocked on: spec; rung 4.
7. **In-place write, resize, and growth of L1/refcount tables.** Obligation: crash-safe ordering is a non-goal
   at first (document it), but never leave a table that `qemu-img check` rejects after a clean exit. Oracle:
   `qemu-img check`, `qemu-img resize` comparisons. Blocked on: spec; rung 6.
8. **Compression.** Obligation: compressed cluster descriptor decode; deflate (raw, no zlib header: UNVERIFIED)
   and, in newer QEMU, zstd via a header extension (UNVERIFIED). Needs a deflate decoder: no dependency is
   allowed without justification (AGENTS.md); decide between hand-written inflate, `miniz_oxide`, or refusing
   compressed images (read as an error). Oracle: `qemu-img convert -c`. Blocked on: spec; dependency decision.
9. **Extended L2 / subclusters.** Obligation: per-subcluster allocation/zero bitmaps (QEMU 5.2+, UNVERIFIED).
   Read first, write later. Oracle: `qemu-img create -o extended_l2=on` (needs cluster-size constraints, check
   the spec). Blocked on: spec.
10. **Snapshots (later).** Internal snapshot table, L1 copies, refcount interplay. Read-only listing first.
    Oracle: `qemu-img snapshot -l/-c`. Blocked on: spec; rungs 4, 7.
11. **Non-goals: encryption (legacy AES and LUKS), external data files, bitmaps/dirty-bitmap extension, and
    `qemu-img` options beyond the above.** Images that use them must be rejected with a clear error naming the
    feature, never misread. (Rejection depends on reading the incompatible/autoclear feature bits: rung 1.)

Cross-cutting: all offsets and counts from the file are untrusted; use checked arithmetic; cap table sizes; no
`unsafe`. Reading qcow2 into the VHD/raw writers is the first user-visible payoff (rung 2 then `convert`).

## 3. Module or separate crate

Recommendation: **module in imgkit now, split later**, which matches PLAN.md. Reasons:
- Nothing is built; a crate boundary now would freeze an I/O trait (`ByteSource`/`ByteSink`, PLAN open decision 2)
  before the first consumer exists.
- The first consumer is imgkit `convert`/`info`; there is no second consumer yet.
- Split triggers: the qcow2 module has its own spec corpus and fixtures (rung 4+), or a second consumer
  (hyperward, vhdkit-style read-only tooling) wants it. Keep it `no_std` + `alloc` behind a narrow reader/writer
  trait from day one so the split is a move, not a rewrite.
- Counterpoint for a separate crate: a read-only qcow2 reader may fit vhdkit's sans-I/O invariant better than
  imgkit's writer role. If the owner wants a read-only `qcow2kit` alongside vhdkit, rungs 1-5 are the natural
  seed and writers stay in imgkit.

## 4. Open questions for the owner

1. May I fetch `qcow2.rst` at the QEMU tag matching 11.1.4 into `D:\reference\qemu\` (a download, needs
   permission)? Everything is blocked without it.
2. Is WSL `qemu-img` an acceptable test oracle (skip-if-absent in tests, never required in CI)?
3. Compression: take a deflate dependency, hand-write inflate, or reject compressed images initially?
4. Minimum QEMU/qcow2 version to support: v3 only, or also v2 (compat 0.10)? zstd compression and extended L2?
5. Read-only first (qcow2 as a `convert` source for Hyper-V), or writer parity from the start?
6. Backing files: support chains at all, and if so is format auto-probing forbidden (explicit format only)?
7. Separate `qcow2kit` read-only crate next to vhdkit, or module-then-split as recommended?
