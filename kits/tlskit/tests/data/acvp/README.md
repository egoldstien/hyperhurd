# NIST ACVP ML-KEM vectors (FIPS 203), reduced

Third-party test vectors from the NIST Automated Cryptographic Validation Protocol server repository, used as DATA by
`tests/mlkem.rs` (`acvp_*`). They were not produced by this crate. Downloaded files are untrusted data; the test parses them
with a std-only JSON reader and checks every value against the crate's output.

## Provenance

- Source: <https://github.com/usnistgov/ACVP-Server>, `git clone --depth 1 --filter=blob:none --sparse`, then
  `git sparse-checkout set gen-val/json-files/ML-KEM-keyGen-FIPS203 gen-val/json-files/ML-KEM-encapDecap-FIPS203`, into an empty
  directory outside this repository, on 2026-12-06. Commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, committed
  2026-12-01T14:56:53-05:00.
- Files read (`internalProjection.json`, which holds the prompt and the expected values together), with their SHA-256:
  `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json`
  `8abb2353f697cb7bc587e6c67810ed6e6ed2338ec8b70a878b4a4598a6193d94` (75 cases, `isSample` false);
  `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`
  `1703c54ffdb4b69362b5f3bcebb07c74663d15acd26027dea62da49c6151e9cf` (`isSample` true).
- Reducer: `trim_acvp_mlkem.py`, kept outside the repository at `D:\reference\nist\tools\` (SHA-256
  `f6ca075b282429400c872ee5706f9610b802926aefb480f7fa1b09bd6efff99d`), run as
  `python -I trim_acvp_mlkem.py <ACVP-Server checkout> tests\data\acvp`. Deterministic: source order, compact JSON, LF.
- Modification notice: the files were reduced, no value was changed. Every test group is kept; the first 8 tests of each `AFT` group
  (key generation: 8 per parameter set, 24 in all; encapsulation: 8 per set, 24 in all) and all 10 tests of each `VAL` group
  (decapsulation with valid and with modified ciphertexts, encapsulation key check, decapsulation key check, per set) are kept;
  `deferred` and fields a group does not use are dropped.
- Output SHA-256: `ML-KEM-keyGen-FIPS203.json` `01bf19b3e46e50923f9eb33126b46e38719910a322de7bb63064a666be8bdd2b`;
  `ML-KEM-encapDecap-FIPS203.json` `5ecd1c61b1102db05eb2839c9757fdf0259ac496d959bdba30c6b0e56d0761bd`.

## Licence

The repository's README ("License") says NIST-developed software is provided as a public service, may be copied, modified and
distributed provided the notice is kept intact and NIST is acknowledged as the source, that modified works carry a notice stating
that they were changed and the nature of the change (given above), and that software developed by NIST employees is not subject
to copyright protection within the United States. The notice, in full: "NIST-developed software is provided by NIST as a public
service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire
notice. [...] NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND [...]". Source: National
Institute of Standards and Technology, ACVP-Server, <https://github.com/usnistgov/ACVP-Server#license>. No licence file is in the
sparse checkout; the README text above is the licence statement.
# NIST ACVP ML-DSA vectors (subset)

Third-party test vectors from the NIST Automated Cryptographic Validation Test System, `usnistgov/ACVP-Server`, directory
`gen-val/json-files/`, at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (the head of the default branch on 2026-12-06). They are DATA used by
`tests/mldsa.rs`, not a dependency. NIST-developed software and data are provided "AS IS" as a public service and are not subject to
copyright protection in the United States; the notice that the repository's `README.md` states under "License" is copied in
`LICENSE-NIST-ACVP-Server.txt`, and this file is the notice that the vectors were **modified** (cases left out, whitespace removed; no
value changed) on 2026-12-06. NIST is the source.

## Provenance

* Downloaded with `curl` from `https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/<directory>/<file>`
  into an empty directory outside this repository, 2026-12-06. SHA-256 of the files as downloaded:

| File | SHA-256 |
|---|---|
| `ML-DSA-keyGen-FIPS204/prompt.json` | `e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953` |
| `ML-DSA-keyGen-FIPS204/expectedResults.json` | `2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85` |
| `ML-DSA-sigGen-FIPS204/prompt.json` | `ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6` |
| `ML-DSA-sigGen-FIPS204/expectedResults.json` | `17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261` |
| `ML-DSA-sigGen-FIPS204-tr1/prompt.json` | `86899023a5ecea4885771516b1e89bd2b480313d21aff820075a2a73f05c9dbf` |
| `ML-DSA-sigGen-FIPS204-tr1/expectedResults.json` | `944cc5224d1b310f6998f965e28f50dff91ca6179efc57dd6e20e74c2c6b9d07` |
| `ML-DSA-sigVer-FIPS204/prompt.json` | `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb` |
| `ML-DSA-sigVer-FIPS204/expectedResults.json` | `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013` |

* `registration.json` of each directory was downloaded too and not copied. The directories are the four ML-DSA vector sets of FIPS 204
  that the repository has: `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` (revision `FIPS204`: expanded private keys),
  `ML-DSA-sigGen-FIPS204-tr1` (revision `FIPS204-tr1`: the keys are given as a seed or in the expanded form) and `ML-DSA-sigVer-FIPS204`.
  `internalProjection.json` (prompt and answers in one file) was not used.
* Subsetting script: `subset_acvp.py`, kept outside the repository (SHA-256 `4607ee887a32b7d357300c813daebf22c746b658ab2d25aecc740c8630f4caa4`, `D:\temp\claude\wt13\mldsa-tools\`), run as
  `python -I subset_acvp.py <download directory> tests/data/acvp`. It keeps the NIST schema (`prompt.json` and `expectedResults.json`,
  with `tgId` and `tcId` unchanged), writes compact JSON, and keeps **8 tests per parameter set** of key generation, **the first 3 tests of each
  group** of signature generation (24 + 48 groups of 15), and **4 invalid and 2 valid tests of each group** of signature verification (12 groups of 15).
  That is 24 + 72 + 144 + 72 = 312 of the 1335 tests (75 + 360 + 720 + 180).

## The whole set

`TLSKIT_ACVP_FULL=<directory with the four unreduced folders> cargo test --release --test mldsa acvp` runs every vector. It was run once
on 2026-12-06 against the files above: all 75 + 360 + 720 + 180 passed (`docs/notes/oracles.md`).

## Format

`prompt.json` has `testGroups[]` with `tgId`, `parameterSet`, `signatureInterface` (`external` or `internal`), `preHash` (`pure` or `preHash`),
`deterministic`, `externalMu`, `keyFormat` and `tests[]` of `tcId` and hex fields (`seed`, `sk`, `pk`, `message`, `context`, `hashAlg`, `rnd`, `mu`,
`signature`); `expectedResults.json` has the answers (`pk`, `sk`, `signature`, `testPassed`) under the same `tgId` and `tcId`. For
`internal` with `externalMu: false` the `message` field is the formatted message `M'` of FIPS 204 Algorithm 7 step 6.
