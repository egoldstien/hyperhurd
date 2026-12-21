# Exporters and channel bindings: sources, decisions and mutation record

Branch `exporter`. Module `src/exporter.rs`; tests `tests/exporter.rs`. Read through `primarysource` on 2026-12-04.
Pure functions over secrets the engines will pass in; no engine is wired yet (open row
`exporter::engines_expose_the_exporter`).

## Sources

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 5705 (PROPOSED STANDARD, current; updated by RFC 8446, 8447, 9846) §4, §5, §6 | read | no-context and context formulas, `uint16` context length, empty context allowed; registry reserves `client finished`, `server finished`, `master secret`, `key expansion`; labels printable ASCII. cite: RFC 5705 §4 "Exporter Definition" (2010-03). https://www.rfc-editor.org/rfc/rfc5705.html#section-4 |
| RFC 5705 errata 4395 (verified) | read | notation only (`[0..length-1]` for `[length]`); no behavioural change |
| RFC 9846 §7.5 (PROPOSED STANDARD, current) | read | TLS-Exporter formula, exporter_secret by default, early exporter separate interface recommended, absent context = empty context. cite: RFC 9846 §7.5 "Exporters" (2026-07). https://www.rfc-editor.org/rfc/rfc9846.html#section-7.5 |
| RFC 9846 §F.1.4 (grep only) | not read | advice to precompute per-label inner secrets and erase `exporter_secret`; not implemented (the exporter keeps the secret) |
| RFC 9846 Appendix D | not read | whether it restates the 1.2 exporter or the extended-main-secret rule: unverified |
| RFC 7627 §5.4 (OBSOLETE, superseded by RFC 9846) | read | on a session without the extended master secret a peer MUST NOT export key material for application-level authentication, "disable RFC 5705"; also disable `tls-unique` |
| RFC 5929 §3.1, §4.1 (PROPOSED STANDARD, current; updated by RFC 9266) | read | `tls-unique` = first Finished sent in the latest handshake (client's for a full one, server's for a resumption); `tls-server-end-point` hash rule (MD5/SHA-1 -> SHA-256, other single hash -> itself, none or several -> undefined). Erratum 9041 (reported, not verified) proposes the identity function for the undefined case: not adopted. |
| RFC 5929 §1, §2, §5 | not read | the `tls-unique:` / `tls-server-end-point:` prefix text and applicability advice: the helpers return the bare value |
| RFC 9266 §2 (PROPOSED STANDARD, current) | read | `tls-exporter`: label `EXPORTER-Channel-Binding`, empty context, 32 octets, only with unique master secrets. RFC 9266 cites RFC 8446 (obsolete, superseded by RFC 9846) |
| RFC 8448 | read via grep | has no exporter output; §3 gives the `exporter_secret` (derive secret "tls13 exp master", `fe22f881...cf50`), used as test input. Errata 5645 and 5720 on file do not touch it |

## Decisions

- TLS 1.2: `Tls12Exporter<H>`, `H` the PRF hash. `Option<&[u8]>` context: `None` omits the length field, `Some(empty)`
  carries it (they differ). TLS 1.3: `Tls13Exporter<H>`, one `&[u8]` context (absent = empty).
- Reserved labels apply to both versions (the registry note is registry-wide). Label 1 to 249 printable ASCII
  (249 = 255 minus `tls13 `; applied to 1.2 too for symmetry). Context at most 65535 for both (RFC 9846 says the
  interface is unchanged). Output 1 to 65535. These caps are implementation choices, not RFC limits.
- 1.2 refuses a non-EMS session by default (`Error::Unsupported`); `allow_without_extended_master_secret()` is the
  explicit opt-in. `tls-exporter` and `tls_unique` have no opt-in.
- The early exporter secret is not accepted: the constructor takes the exporter secret only.
- `tls_server_end_point` takes the DER and a `CertSignatureHash`; the caller (who parses X.509) says which hash the
  signature uses. MD5 is in the enum only to select SHA-256; the crate has no MD5.
- Secrets are copied into `Vec`s zeroized on drop; `Debug` prints no secret. Drop zeroization is best effort and has no
  test (not observable safely without `unsafe`).

## Oracle statement

No published exporter output exists for 1.2 or 1.3. Expected values are computed in the test by a reference written
from the formulas using only `Hmac` (naive P_hash; HKDF-Expand-Label with the label bytes spelled out); it shares no
code with `exporter`, `prf` or `hkdf`. See `docs/notes/oracles.md`. A shared misreading of the RFC text would not be
caught; the formulas were read from the RFC text above.

## Mutation record (all reverted; each failed the named test)

| Mutation | Failed |
|---|---|
| randoms swapped (server then client) | `tls12_exporter_rfc5705` |
| context length field dropped | `tls12_exporter_rfc5705`, `tls_exporter_channel_binding` |
| `key expansion` removed from the reserved set (changed spelling) | `reserved_labels_are_refused` |
| context cap `>` to `>=` | `limits_are_enforced` |
| 1.3 label `"exporter"` changed | `tls13_exporter`, `tls_exporter_channel_binding` |
| 1.3 context not hashed | `tls13_exporter`, `tls_exporter_channel_binding`, `limits_are_enforced` |
| 1.3 inner Derive-Secret over the context instead of `""` | `tls13_exporter` |
| `EXPORTER-Channel-Binding` altered | `tls_exporter_channel_binding` |
| SHA-256 arm (MD5/SHA-1/SHA-256) switched to SHA-224 | `channel_binding_end_point_and_unique` |
| EMS gate in `export_into` or `channel_binding` removed | `extended_master_secret_gate` |
| output cap off by one | `export_into_checks_the_buffer_length` (first survived: only `export` was tested; test added) |
| printable-ASCII bound widened | `reserved_labels_are_refused` |
| zeroize on drop removed | survives: not testable, stated above |

## Open points

- Engines must call these with the session's real secrets (open row). The engine owns the EMS flag and, for 1.3,
  keeps only the exporter secret, not the early one.
- Owner decision: whether to precompute per-label secrets (RFC 9846 §F.1.4) once the label set is known.
