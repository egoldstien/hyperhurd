# C2SP survey: what to add to primarysource

Date: 2026-12-04. Research only; nothing in primarysource or any other repository was modified. Sources: github.com/C2SP
(4 public repositories), c2sp.org and its manual, the GitHub contents/tags API pages (all public, fetched through a
summarising fetch tool, so counts are as that tool reported them).

## Finding that changes the question

**`primarysource` already has a C2SP text corpus.** `primarysource/c2sp/` (713 lines) and `docs/c2sp.md` ship: 31
specifications from `C2SP/C2SP`, pinned at commit `09f3e519` (11 Nov 2026), heading-anchored refs
(`c2sp:static-ct-api@09f3e51§Log Entries¶2`), tools `c2sp_read/search/outline/cite/docs`, licence CC BY 4.0 recorded in
`catalogue.json`. Upstream's top-level `*.md` listing today matches that catalogue name for name (31 files). So the
remaining work on text is the "Open" list in `docs/c2sp.md` section 6 (per-spec tag pins, FTS5, c2sp.org URL in
`cite:`), and the genuinely missing piece is **test vectors**. `primarysource/cavp/` is the precedent for a case-level
(non-document) collection and is the model to extend.

## Inventory

| Item | URL | Format | Licence | Size | Versioning | Section-precise | Relevance here | Fit |
|---|---|---|---|---|---|---|---|---|
| C2SP specs (31 `.md`: BLAKE3, FLOE, XAES-256-GCM, age, age-plugin, chacha20-poly1305-siv, chacha8rand, chunked-encryption, cocktail-dkg, det-keygen, https-bastion, httpsig-pq, jq255, kopis, mtc-tlog, passkey-record, phc-strings, sequencehash, signed-note, static-ct-api, tlog-checkpoint, tlog-cosignature, tlog-list, tlog-mirror, tlog-policy, tlog-proof, tlog-tiles, tlog-witness, upki-revocation, vrf-r255, well-known-ssh-hosts) | github.com/C2SP/C2SP, c2sp.org/<name> | GitHub-flavoured Markdown, YAML front matter | CC BY 4.0 (specs); BSD-1-Clause (code/data) | ~717 KB in the pinned import | 35 semver tags `<spec>/vX.Y.Z` (immutable; 0.x draft, 1.x stable, `-rc.N`); only ~19 of 31 specs have any tag | yes (ATX headings) | CT/transparency (static-ct-api, tlog-*, signed-note), AEAD (XAES-256-GCM), none for TLS/DTLS/RDP wire work | **already done**; improve pins |
| Wycheproof | github.com/C2SP/wycheproof, `testvectors_v1/` | JSON (+ `schemas/`), one file per algorithm/parameter set, ~100+ files seen, 0.1 to 1.9 MB each | Apache-2.0 | order 100 MB total (not measured) | no releases; 643 commits; tag `wycheproof-v0-vectors` for the old data; file `source.version` still says `0.9rc5` | by case (`tcId`) | **High**: AES-GCM/CCM, ChaCha20-Poly1305, ECDSA/ECDH (P-256/384/521, DER and P1363), RSA, HKDF, HMAC, X25519, Ed25519. tlskit's audit rows cite no published malformed-signature corpus (ROADMAP ECDSA DER row) | yes, as a **vectors** corpus |
| CCTV | github.com/C2SP/CCTV | per-algorithm dirs (ML-DSA, ML-KEM, RFC6979, age, cocktail-dkg, ed25519, jq255, keygen, kopis, sequencehash); mostly JSON plus Go helpers, some plain text | repo LICENSE files exist (ed25519 has one, 1.5 KB); not read, API licence endpoint 404 | small: `ed25519vectors.json` 351 KB | none observed | by directory, mixed formats | Medium: ed25519 (incl. re-encoding edge cases), RFC6979 (tlskit ECDSA), ML-KEM/ML-DSA (future TLS PQ) | maybe: per-directory importers, later |
| x509-limbo | github.com/C2SP/x509-limbo | single `limbo.json` (schema `limbo-schema.json`), also bundles BetterTLS-derived cases | Apache-2.0 | not measured | no tags (empty tag list), README says "work in progress" | by testcase id | **High** for `pkix`/certledger (path validation) rather than tlskit | yes as vectors corpus, after Wycheproof |
| `C2SP/C2SP` subdirectories (XAES-256-GCM, chacha8rand, det-keygen, jq255, kopis) | same repo | reference vectors beside the specs | BSD-1-Clause | small | repo commits | n/a | low | no (docs/c2sp.md already excludes them) |
| c2sp.org rendered site | c2sp.org/<spec>@<version> | HTML rendering of the same Markdown | as above | n/a | immutable per tag | n/a | gives stable permalinks for `cite:` | not a corpus; use for URLs |
| C2SP manual, maintainers, CoC | c2sp.org/-/manual, /-/maintainers, /-/coc | Markdown/HTML | CC BY 4.0 | tiny | n/a | n/a | none | no (version/URL rules are read above; the manual is the authority for tag and URL grammar) |

There are no other C2SP datasets: the organisation has four repositories (C2SP, wycheproof, CCTV, x509-limbo).
Wycheproof also carries a `c2sp/chunked_encryption_aes_{128,256}_gcm` vector set that backs the chunked-encryption spec.

## Vectors need a different corpus type

Yes. A vector is not a document: the unit is a case, a result is `valid|invalid|acceptable` with flags, and the useful
operations are "give me tcId 123 of this file" and "which cases carry flag X in this group", not full-text search over
prose. The same reasoning is already written into `docs/cavp.md`. Recommendation: a `vectors` collection type sharing
`cavp`'s shape (sets, groups, read, find, cite), with Wycheproof and limbo as new sources rather than new packages.

## Recommendation: first 2 to 3 items

1. **Wycheproof as a `vectors` source** (highest value; tlskit and every AEAD/ECDSA/RSA/ECDH consumer in the workspace
   benefit). Pin a commit, import only chosen families.
2. **c2sp text: finish the tag pins** (small change to the existing adapter): record `<spec>/vX.Y.Z` tag to commit
   mappings and emit `https://c2sp.org/<spec>@<version>` in `cite:` where a tag exists.
3. **x509-limbo as a `vectors` source** (one JSON file, stable schema), serving pkix/certledger; CCTV is the later,
   per-directory follow-up (ed25519 and RFC6979 first).

## Adapter sketches

### A. `c2sp` (text; exists, extend)

- fetch: top-level `*.md` at `raw.githubusercontent.com/C2SP/C2SP/<commit>/<name>.md`, sha256 per file (as built).
- index: headings plus blocks; unit `block`.
- ref: `c2sp:<name>[@<commit-or-tag>]§<heading>[¶n]`. Add `@v1.1.0` as a tag form (resolve through the tag table;
  a tag is immutable, so it is the better pin than a bare commit).
- cite: `c2sp:age@v1.1.0 §Header (CC BY 4.0, https://c2sp.org/age@v1.1.0)`; `span:` hash as now.
- status line: `status: tag v1.1.0 (stable)` / `draft (v0.x)` / `untagged (main @ 09f3e51)`; flag a spec whose
  latest tag is older than the pinned commit as "changed since tag".

### B. `vectors` (new type; Wycheproof, limbo, CCTV as sources)

- fetch: `vectors.toml` entries pinned to a commit and a sha256 per file (cavp's rule: an entry without a pin is
  refused; never a branch). Wycheproof: `testvectors_v1/<name>_test.json` plus `schemas/`. limbo: `limbo.json`
  and `limbo-schema.json`. Read the stream into memory; bound file size, group and case counts.
- index schema (JSON per set, like `cavp/sets/<id>.json`):
  `set_id, source{repo,commit,path,sha256,licence}, algorithm, schema, header, notes{flag: {bugType, description}},
  groups[{id, params{...}, tests[{id, comment, flags[], result, fields{...}}]}]`. Wycheproof group params (`keySize`,
  `ivSize`, `tagSize`, curve, `sha`, key material) stay in `params`; hex fields are kept as strings and compared
  without case or `0x` as `cavp_find` does. limbo maps to `id`, `features`, `expected_result`, `validation_kind`,
  `description` and the PEM `peer_certificate` etc. in `fields`.
- ref grammar:
  - `wycheproof:aes_gcm_test` (set), `wycheproof:aes_gcm_test#tcId-123` (case; also `#123`), `#group-2` (a group),
    `#flag-CounterWrap` (the filtered list, the one non-citation form).
  - `x509-limbo:limbo#<testcase-id>`; `cctv:ed25519/ed25519vectors#<n>`.
  - `@<commit-prefix>` after the set name selects a pinned import, as in `c2sp`.
- tools: `vectors_sets`, `vectors_groups`, `vectors_read(ref)`, `vectors_find(set, field, value | flag)`,
  `vectors_cite(ref)`; same fixed footer.
- cite line: `cite: wycheproof aes_gcm_test tcId 123 (group 2: ivSize 96, tagSize 128), C2SP/wycheproof@<sha>, Apache-2.0`.
- status/flag lines: `result: invalid`, `flags: ModifiedTag [AUTH_BYPASS: ...]` (bugType and description from `notes`),
  and for the set `status: source.version 0.9rc5 (unchanged though commit moved)` so a reader does not mistake the file
  version for the data version. A case whose result is `acceptable` states that implementations may go either way and
  names the flag (e.g. `SmallIv`, `WeakParams`), since tlskit must record which side it takes.
- Licence: Apache-2.0 requires the notice kept; the cite line carries it, and no vector data enters the repository
  (tests use invented vectors, per primarysource's AGENTS.md).

## Could not verify

- Exact size of `testvectors_v1/` and the full file count (the listing was truncated at ~100 KB of API text; the total
  of 100+ files is a floor).
- Wycheproof RSA, X25519/XDH and ML-KEM/ML-DSA file names beyond what was seen, and whether the whole `testvectors_v1`
  tree has any file whose `schema` differs from the AEAD schema (only `aes_gcm_test.json` was inspected).
- CCTV and the `C2SP/C2SP` repository licence files (GitHub's licence endpoint returned 404 for CCTV; only the ed25519
  LICENSE exists as a 1.5 KB file I did not read). The c2sp.org rendered spec listing page was not retrievable as a
  list; the repository tree stood in for it.
- limbo testcase count, id scheme and field names (the README does not state them; read `limbo-schema.json` first).
- Whether upstream `main` has moved past the pinned `09f3e519` (not compared), and which specs have tags beyond the
  35 listed (tags API page may be paginated; one page of 100 was requested and 35 returned).
