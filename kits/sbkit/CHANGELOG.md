# Changelog

## Unreleased (on main, not published)

- `verdict`: every `FirmwareDefined` step now carries a `Reason`: `LeftToFirmware(Gap)` where UEFI does not decide (a
  failing signature among several), or `CouldNotAsk(Shortfall)` where sbkit could not put the question (no digest,
  unhandled `dbx` entries, caps, verifier unsupported or failed, unknown certificate type, inconsistent modes). `Step`
  gains a `reason` field. The answer is still never `Allowed`.
- **Fix, affects 0.1.0:** the SBAT parser stopped at the first NUL, but shim reads past a NUL that follows a blank
  line or a CRLF. A crafted `.sbat` or level could therefore pass in 0.1.0 while shim refuses it.
- Modes (`mode`): the four states of UEFI 2.11 Figure 32.4, exactly its eight transitions, and an enforcement answer.
- IEIT mapping (`ieit`): evidence to the Image Execution Information action of Table 32.5, with its gap for unsigned images.
- Seam (`seam`): the `Hasher` and `Pkcs7Verifier` traits the caller implements and the To-Be-Signed hash helper; with no
  verifier nothing is ever "allowed".
- Entry kinds (`types`): the fifteen signature types and their data sizes.
- SBAT: the missing-section rule by loader kind, `SbatPolicy` values, level datestamp; a 4096-row cap in the parsers.
- `evaluate`: one verdict and a trace from the image, `db`, `dbx`, `dbt`, the modes and SBAT, over traits the caller
  implements for PKCS #7, certificate fields and hashing. Includes the `dbx` certificate and timestamp rules.
- The caller's verifier must report complete chains (see `seam`); sbkit cannot detect a certificate left out.
- The verifier is also given the `dbx` and `dbt` certificates to complete chains with, so an issuer in `dbx` that the
  signature does not embed is found. A `.sbat` section that does not parse can be passed as such and is refused.
- **Fix, affects 0.1.0:** `sbkit-cli check` could report `allowed-by-db-hash` for a signed image although a `dbx` dump
  it was given held certificate entries (or hash entries of another algorithm) it had not checked; with no `--dbx` it
  now says so.
- Microsoft authorities (`ms`): name a certificate by bytes against a caller-supplied `(name, DER)` table and report expiry from a
  caller-read `notAfter`. The library holds no table of names or dates; the rows stay open for the real data.
- Still no signature or certificate verification of its own: without a caller-supplied verifier a signed image is not
  reported "allowed" where `dbx` could revoke it.

## 0.1.0 (first release: digest lookup and SBAT only)

This release verifies no signature and no certificate; see the README.

- M0 (2026-12-05): sources, roadmap and owner decisions (`docs/sources.md`, `ROADMAP.md`).
- First slice: image-digest lookups in `db` and `dbx` with `dbx` winning (`sb.db.hash`, `sb.dbx.hash`) and the SBAT
  parse and generation comparison read from shim (`sb.sbat.parse-seam`, `sb.sbat.compare`).
- `sbkit-cli`: `dbx` and `sbat` subcommands, and `check` (image digest or PE file against db and dbx dumps and an
  SbatLevel payload, every step shown as text or JSON; verifies no signature).
- Publishing preparation (`docs/publishing.md`, `.github/workflows/release.yml`); nothing run, nothing published.
- Not yet: certificate chains and PKCS #7 (a trait seam, D1), `EFI_CERT_X509_SHA*` revocation, timestamps, modes, the
  verdict trace, real data. All are `[open]` rows in `ROADMAP.md`.
